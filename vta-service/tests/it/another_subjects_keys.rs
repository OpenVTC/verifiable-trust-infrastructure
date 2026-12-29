//! The keys of a DID that is an access-control subject here are that subject's
//! authority: they are released, or changed in its DID document, only for a
//! caller that could write its entry.
//!
//! In-process harness only, as `signing_as_another_subject`, whose fixture this
//! uses: a subject X whose key the VTA holds in a context the caller
//! administers.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use vta_sdk::provision_integration::http::AdminScope;
use vta_sdk::trust_tasks as t;
use vta_service::test_support::{SoftAuthenticator, sign_as_for, sign_with_vm, super_admin_claims};
use vti_common::acl::{AclEntry, Role, delete_acl_entry, get_acl_entry, store_acl_entry};

use super::signing_as_another_subject::{
    CALLER, CTX, World, admin, as_caller, authenticate_doc, caller, post, redeem, unsigned, world,
    world_in, x_key,
};

pub(super) const RP_ID: &str = "vta.test";
pub(super) const ORIGIN: &str = "https://vta.test";

/// A request the caller makes over TSP, as itself.
pub(super) async fn over_tsp(w: &World, type_uri: &str, payload: Value) -> Value {
    let mut doc = serde_json::from_value(unsigned(w, type_uri, &caller(), payload)).unwrap();
    sign_as_for(CALLER, "authentication", &mut doc);
    let framed = vta_sdk::tsp_binding::wrap_envelope(&serde_json::to_vec(&doc).unwrap());
    let reply =
        vta_service::messaging::tsp_inbound::dispatch_one(&w.ctx.state, &framed, &caller()).await;
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    reply["document"].clone()
}

/// A did:webvh this VTA holds in [`CTX`], with an entry of `contexts`.
pub(super) async fn webvh_subject(w: &World, contexts: Vec<String>) -> String {
    webvh_subject_with(w, contexts, false).await
}

/// [`webvh_subject`], with its `did:scid` listed in its document or not.
async fn webvh_subject_with(w: &World, contexts: Vec<String>, scid_alias: bool) -> String {
    webvh_subject_at(w, "https://subject.example/", contexts, scid_alias).await
}

/// [`webvh_subject_with`], hosted at `url`. Two worlds derive the same keys, so
/// their DIDs at one URL are the same DID when made in the same second.
pub(super) async fn webvh_subject_at(
    w: &World,
    url: &str,
    contexts: Vec<String>,
    scid_alias: bool,
) -> String {
    let operator = super_admin_claims();
    let token = w.ctx.mint_token(&operator.did, "admin", vec![]).await;
    let mut doc = serde_json::from_value(unsigned(
        w,
        t::TASK_WEBVH_DIDS_CREATE_1_2,
        &operator.did,
        json!({ "contextId": CTX, "url": url, "scidAlsoKnownAs": scid_alias }),
    ))
    .unwrap();
    vta_service::test_support::sign_as_test_admin(&mut doc);
    let (status, body) = post(w, Some(&token), &serde_json::to_value(&doc).unwrap()).await;
    assert_eq!(status, StatusCode::OK, "create: {body}");
    let did = body["payload"]["did"].as_str().unwrap().to_string();
    store_acl_entry(
        &w.ctx.acl_ks,
        &AclEntry::new(&did, Role::Admin, "test").with_contexts(contexts),
    )
    .await
    .unwrap();
    did
}

/// The published document of `did`.
pub(super) async fn document_of(w: &World, did: &str) -> Value {
    let log = vta_service::webvh_store::get_did_log(&w.ctx.state.webvh_ks, did)
        .await
        .unwrap()
        .unwrap();
    let last = log.lines().rfind(|l| !l.trim().is_empty()).unwrap();
    serde_json::from_str::<Value>(last).unwrap()["state"].clone()
}

/// `did`'s document as this VTA resolves it once its cache has the log head.
async fn resolves_to_head(w: &World, did: &str) {
    let mut resolver = w.ctx.state.did_resolver.clone().unwrap();
    let doc = document_of(w, did).await;
    resolver
        .add_did_document(did, serde_json::from_value(doc).unwrap())
        .await;
}

/// `did`'s document with the caller's own key among those that authenticate it.
pub(super) async fn with_callers_key(w: &World, did: &str) -> (Value, String) {
    let mut doc = document_of(w, did).await;
    let vm = format!("{did}#another");
    doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": vm, "type": "Multikey", "controller": did,
            "publicKeyMultibase": caller().strip_prefix("did:key:").unwrap(),
        }));
    doc["authentication"]
        .as_array_mut()
        .unwrap()
        .push(json!(vm));
    (doc, vm)
}

pub(super) async fn update_document(w: &World, did: &str, doc: &Value) -> (StatusCode, Value) {
    as_caller(
        w,
        t::TASK_WEBVH_DIDS_UPDATE_1_1,
        json!({ "did": did, "document": doc }),
    )
    .await
}

pub(super) async fn use_passkeys(w: &World) {
    let mut cfg = w.ctx.state.config.write().await;
    cfg.services.webauthn = true;
    cfg.public_url = Some(ORIGIN.into());
}

/// Enrol the software authenticator on `did`, asked by the caller.
pub(super) async fn enrol(w: &World, did: &str, a: &SoftAuthenticator) -> (StatusCode, Value) {
    let (status, body) = as_caller(
        w,
        t::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1,
        json!({ "did": did }),
    )
    .await;
    if status != StatusCode::OK {
        return (status, body);
    }
    submit(w, did, a, &body).await
}

/// Answer the challenge `started` for `did`.
async fn submit(
    w: &World,
    did: &str,
    a: &SoftAuthenticator,
    started: &Value,
) -> (StatusCode, Value) {
    let r = a.register(
        RP_ID,
        ORIGIN,
        started["payload"]["challenge"].as_str().unwrap(),
    );
    as_caller(
        w,
        t::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2,
        json!({
            "did": did,
            "ceremonyId": started["payload"]["ceremonyId"],
            "credentialId": r.credential_id,
            "publicKeyMultibase": r.public_key_multibase,
            "coseAlgorithm": r.cose_algorithm,
            "attestationObject": r.attestation_object,
            "clientDataJSON": r.client_data_json,
            "authenticatorData": r.authenticator_data,
            "transports": [],
        }),
    )
    .await
}

async fn rest(w: &World, path: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .uri(path)
        .method("POST")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "192.0.2.1")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = w.router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Sign in as `did` with its passkey `vm`.
async fn passkey_sign_in(w: &World, did: &str, vm: &str, a: &SoftAuthenticator) -> StatusCode {
    let (status, started) = rest(w, "/auth/passkey-login/start", json!({ "subject": did })).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let challenge = started["challenge"].as_str().unwrap();
    let s = a.assert(RP_ID, ORIGIN, &URL_SAFE_NO_PAD.encode(challenge), true);
    let (status, body) = rest(
        w,
        "/auth/passkey-login/finish",
        json!({
            "sessionId": started["sessionId"],
            "credentialId": s.credential_id,
            "authenticatorData": s.authenticator_data,
            "clientDataJSON": s.client_data_json,
            "signature": s.signature,
            "verificationMethod": vm,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    status
}

/// The private key a release over TSP answers `caller` with, if it does.
pub(super) async fn export(w: &World, key_id: &str) -> Result<String, String> {
    let reply = over_tsp(
        w,
        t::TASK_KEYS_EXPORT_SECRET_0_1,
        json!({ "keyId": key_id }),
    )
    .await;
    match reply["payload"]["privateKeyMultibase"].as_str() {
        Some(secret) => Ok(secret.to_string()),
        None => {
            assert_eq!(reply["payload"]["code"], "permissionDenied", "{reply}");
            Err(reply["payload"]["message"].as_str().unwrap().to_string())
        }
    }
}

/// A refusal names nothing of the subject's entry.
fn says_nothing_of_the_entry(text: &str) {
    for word in ["role", "unrestricted", "entry", "scope", CTX] {
        assert!(!text.contains(word), "{word}: {text}");
    }
}

async fn set_contexts(w: &World, did: &str, contexts: Vec<String>) {
    let mut entry = get_acl_entry(&w.ctx.acl_ks, did).await.unwrap().unwrap();
    entry.allowed_contexts = contexts;
    store_acl_entry(&w.ctx.acl_ks, &entry).await.unwrap();
}

async fn refusals(w: &World) -> usize {
    w.ctx
        .state
        .audit_ks
        .prefix_iter_raw("log:")
        .await
        .unwrap()
        .iter()
        .filter_map(|(_, raw)| serde_json::from_slice::<vta_audit::VtaAuditEnvelope>(raw).ok())
        .filter(|row| match &row.event {
            vta_audit::VtaAuditEvent::VtaOperation(op) => {
                op.action == "subject.authority-refused"
                    && op.outcome == "denied"
                    && row.actor_did_plain == Some(caller())
            }
            _ => false,
        })
        .count()
}

/// A subject's private key is released to an administrator that could write its
/// entry, and to no other administrator of the key's context.
#[tokio::test]
async fn a_subjects_key_is_released_with_authority_over_its_entry() {
    let w = world(AdminScope::Unrestricted, admin()).await;
    let key_id = x_key(&w).await;
    let text = export(&w, &key_id).await.unwrap_err();
    says_nothing_of_the_entry(&text);
    assert_eq!(refusals(&w).await, 1);

    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    export(&w, &key_id).await.unwrap();
    // A DID with no entry is no subject.
    set_contexts(&w, &w.x, vec![]).await;
    delete_acl_entry(&w.ctx.acl_ks, &w.x).await.unwrap();
    export(&w, &key_id).await.unwrap();
    assert_eq!(refusals(&w).await, 1);
}

/// The same for each key of a did:webvh subject, those of its document and
/// those that write its log.
#[tokio::test]
async fn every_key_of_a_did_webvh_subject_is_held_to_its_entry() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![]).await;
    let (_, body) = as_caller(&w, t::TASK_KEYS_LIST_0_2, json!({})).await;
    let keys: Vec<String> = body["payload"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["keyId"].as_str().unwrap().to_string())
        .filter(|k| k.starts_with(&y))
        .collect();
    assert!(keys.len() >= 2, "{keys:?}");
    for key in &keys {
        says_nothing_of_the_entry(&export(&w, key).await.unwrap_err().replace(key, ""));
    }
    set_contexts(&w, &y, vec![CTX.into()]).await;
    for key in &keys {
        export(&w, key)
            .await
            .unwrap_or_else(|e| panic!("{key}: {e}"));
    }
}

/// A key enters a subject's document only from a caller that could write its
/// entry. A change that brings no key in is any context administrator's.
#[tokio::test]
async fn a_key_enters_a_subjects_document_with_authority_over_its_entry() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![]).await;
    let before = document_of(&w, &y).await;
    let (doc, vm) = with_callers_key(&w, &y).await;
    let (status, body) = update_document(&w, &y, &doc).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    says_nothing_of_the_entry(body["payload"]["message"].as_str().unwrap());
    assert_eq!(document_of(&w, &y).await, before);
    assert!(refusals(&w).await >= 1);

    let mut service = before.clone();
    service["service"] = json!([{
        "id": format!("{y}#s"), "type": "LinkedDomains",
        "serviceEndpoint": "https://subject.example/",
    }]);
    let (status, body) = update_document(&w, &y, &service).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    set_contexts(&w, &y, vec![CTX.into()]).await;
    let (status, body) = update_document(&w, &y, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    resolves_to_head(&w, &y).await;
    let mut doc = serde_json::from_value(authenticate_doc(&w, &y).await).unwrap();
    sign_with_vm(CALLER, &vm, "authentication", &mut doc);
    redeem(&w, &y, &serde_json::to_value(&doc).unwrap()).await;
}

/// Rotation replaces a subject's keys with ones this VTA generates, which its
/// context's administrator may do and is given none of.
#[tokio::test]
async fn a_subjects_keys_are_rotated_by_its_contexts_administrator() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![]).await;
    let (status, body) =
        as_caller(&w, t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, json!({ "did": y })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let doc = document_of(&w, &y).await;
    for vm in doc["verificationMethod"].as_array().unwrap() {
        export(&w, vm["id"].as_str().unwrap()).await.unwrap_err();
    }
}

/// A passkey is enrolled on a subject by a caller that could write its entry.
#[tokio::test]
async fn a_passkey_is_enrolled_with_authority_over_the_subjects_entry() {
    let w = world(AdminScope::Context, admin()).await;
    use_passkeys(&w).await;
    let y = webvh_subject(&w, vec![]).await;
    let a = SoftAuthenticator::new(0x33);
    let (status, body) = enrol(&w, &y, &a).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    says_nothing_of_the_entry(body["payload"]["message"].as_str().unwrap());

    // The entry as it stands when the enrolment ends decides.
    set_contexts(&w, &y, vec![CTX.into()]).await;
    let (_, started) = as_caller(
        &w,
        t::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1,
        json!({ "did": y }),
    )
    .await;
    set_contexts(&w, &y, vec![]).await;
    let (status, body) = submit(&w, &y, &a, &started).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    set_contexts(&w, &y, vec![CTX.into()]).await;
    let (status, body) = enrol(&w, &y, &a).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    resolves_to_head(&w, &y).await;
    let vm = body["payload"]["verificationMethod"]["id"]
        .as_str()
        .unwrap();
    assert_eq!(passkey_sign_in(&w, &y, vm, &a).await, StatusCode::OK);
}

/// The log of a `did:webvh` no VTA here keeps, and its DID.
async fn a_log_from_elsewhere() -> (String, String) {
    let elsewhere = world(AdminScope::Context, admin()).await;
    let did = webvh_subject_at(&elsewhere, "https://elsewhere.example/", vec![], false).await;
    let log = log_of(&elsewhere, &did).await.unwrap();
    (did, log)
}

async fn log_of(w: &World, did: &str) -> Option<String> {
    vta_service::webvh_store::get_did_log(&w.ctx.state.webvh_ks, did)
        .await
        .unwrap()
}

/// `vta/webvh/dids/create` with a log made elsewhere, asked by the caller.
async fn import_log(w: &World, log: &str) -> (StatusCode, Value) {
    as_caller(
        w,
        t::TASK_WEBVH_DIDS_CREATE_1_2,
        json!({
            "contextId": CTX, "url": "https://subject.example/", "didLog": log,
            "setPrimary": false,
        }),
    )
    .await
}

/// `log`'s first entry with the caller's key in its document, unsigned, and
/// with `did` in place of its own DID.
async fn unverifiable_log(log: &str, did: &str, as_did: &str) -> String {
    let mut entry: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    let vm = json!({
        "id": format!("{did}#another"), "type": "Multikey", "controller": did,
        "publicKeyMultibase": caller().strip_prefix("did:key:").unwrap(),
    });
    let state = &mut entry["state"];
    state["authentication"]
        .as_array_mut()
        .unwrap()
        .push(vm["id"].clone());
    state["verificationMethod"].as_array_mut().unwrap().push(vm);
    entry.to_string().replace(did, as_did)
}

/// The caller's key, named as a method of `did`, does not sign in as it.
async fn callers_key_is_not_a_method_of(w: &World, did: &str) {
    let mut doc = serde_json::from_value(authenticate_doc(w, did).await).unwrap();
    sign_with_vm(
        CALLER,
        &format!("{did}#another"),
        "authentication",
        &mut doc,
    );
    let (status, body) = post(w, None, &serde_json::to_value(&doc).unwrap()).await;
    assert_ne!(status, StatusCode::OK, "{did}: {body}");
}

/// An imported log is verified whole, whoever imports it.
#[tokio::test]
async fn a_log_that_does_not_verify_is_not_imported() {
    let (did, log) = a_log_from_elsewhere().await;
    let w = world(AdminScope::Unrestricted, admin()).await;
    let twice = format!("{}\n{}", log.trim(), log.trim());
    for (as_did, log) in [
        (did.as_str(), unverifiable_log(&log, &did, &did).await),
        (
            "did:webvh:QmNeverHeldHere:subject.example",
            unverifiable_log(&log, &did, "did:webvh:QmNeverHeldHere:subject.example").await,
        ),
        (
            "did:web:subject.example",
            unverifiable_log(&log, &did, "did:web:subject.example").await,
        ),
        (did.as_str(), twice),
        (did.as_str(), String::new()),
    ] {
        let (status, body) = import_log(&w, &log).await;
        assert_ne!(status, StatusCode::OK, "{as_did}: {body}");
        assert_eq!(log_of(&w, as_did).await, None);
        callers_key_is_not_a_method_of(&w, as_did).await;
    }
    let (status, body) = import_log(&w, &log).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["did"], json!(did));
}

/// An import adds a DID: one kept here, in any context, stays as it is.
#[tokio::test]
async fn a_log_import_replaces_no_did_kept_here() {
    let w = world(AdminScope::Unrestricted, admin()).await;
    let did = webvh_subject(&w, vec![CTX.into()]).await;
    let ks = &w.ctx.state.webvh_ks;
    let log = log_of(&w, &did).await.unwrap();
    let mut record = vta_service::webvh_store::get_did(ks, &did)
        .await
        .unwrap()
        .unwrap();
    record.context_id = "elsewhere".into();
    vta_service::webvh_store::store_did(ks, &record)
        .await
        .unwrap();

    for with in [log.clone(), unverifiable_log(&log, &did, &did).await] {
        let (status, body) = import_log(&w, &with).await;
        assert_ne!(status, StatusCode::OK, "{body}");
    }
    let after = vta_service::webvh_store::get_did(ks, &did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.context_id, "elsewhere");
    assert_eq!(log_of(&w, &did).await, Some(log));
    callers_key_is_not_a_method_of(&w, &did).await;
}

/// Nor is this VTA's own identity, kept here or not.
#[tokio::test]
async fn a_log_import_is_not_of_this_vtas_own_did() {
    let (did, log) = a_log_from_elsewhere().await;
    let w = world(AdminScope::Unrestricted, admin()).await;
    let contexts = &w.ctx.state.contexts_ks;
    if vta_service::contexts::get_context(contexts, "vta")
        .await
        .unwrap()
        .is_none()
    {
        vta_service::contexts::create_context(contexts, "vta", "vta")
            .await
            .unwrap();
    }
    let mut own = vta_service::contexts::get_context(contexts, "vta")
        .await
        .unwrap()
        .unwrap();
    own.did = Some(did.clone());
    vta_service::contexts::store_context(contexts, &own)
        .await
        .unwrap();
    let (status, body) = import_log(&w, &log).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(log_of(&w, &did).await, None);
}

/// A log for a subject is imported with authority over its entry.
#[tokio::test]
async fn a_subjects_log_is_imported_with_authority_over_its_entry() {
    let (did, log) = a_log_from_elsewhere().await;
    let w = world(AdminScope::Context, admin()).await;
    store_acl_entry(&w.ctx.acl_ks, &AclEntry::new(&did, Role::Admin, "test"))
        .await
        .unwrap();
    let before = refusals(&w).await;
    let (status, body) = import_log(&w, &log).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    says_nothing_of_the_entry(&body.to_string());
    assert_eq!(refusals(&w).await, before + 1);
    assert_eq!(log_of(&w, &did).await, None);

    set_contexts(&w, &did, vec![CTX.into()]).await;
    let (status, body) = import_log(&w, &log).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A document is signed under a method of the signer's own. A method of
/// another DID in the signer's document is not one of them.
#[tokio::test]
async fn a_document_is_not_signed_under_another_dids_method() {
    let w = world(AdminScope::Unrestricted, admin()).await;
    let key_id = x_key(&w).await;
    let x_public = w.x.strip_prefix("did:key:").unwrap().to_string();
    let x_method = format!("{}#{x_public}", w.x);
    let signer = webvh_subject(&w, vec![CTX.into()]).await;
    let (mut doc, own_method) = with_callers_key(&w, &signer).await;
    doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": x_method, "type": "Multikey", "controller": w.x,
            "publicKeyMultibase": x_public,
        }));
    doc["authentication"]
        .as_array_mut()
        .unwrap()
        .push(json!(x_method));
    w.ctx
        .state
        .did_resolver
        .clone()
        .unwrap()
        .add_did_document(&signer, serde_json::from_value(doc).unwrap())
        .await;
    store_acl_entry(
        &w.ctx.acl_ks,
        &AclEntry::new(&signer, Role::Application, "test").with_contexts(vec![CTX.into()]),
    )
    .await
    .unwrap();
    let token = w
        .ctx
        .mint_token(&signer, "application", vec![CTX.into()])
        .await;

    for recipient in [w.vta.clone(), "did:web:rp.example".to_string()] {
        let mut document = authenticate_doc(&w, &w.x).await;
        document["issuer"] = json!(signer);
        document["recipient"] = json!(recipient);
        let mut request = serde_json::from_value(unsigned(
            &w,
            t::TASK_KEYS_SIGN_DOCUMENT_0_1,
            &signer,
            json!({ "keyId": key_id, "document": document, "proofPurpose": "authentication" }),
        ))
        .unwrap();
        sign_with_vm(CALLER, &own_method, "authentication", &mut request);
        let (status, body) = post(&w, Some(&token), &serde_json::to_value(&request).unwrap()).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        let code = body["payload"]["code"].as_str().unwrap();
        assert!(code.ends_with("issuerMismatch"), "{body}");
    }
}

/// A log verifies at any entry. One that stops before a key's removal gives
/// nobody that key, whenever the DID becomes a subject.
#[tokio::test]
async fn a_key_removed_since_an_imported_logs_last_entry_does_not_sign_in() {
    let elsewhere = world(AdminScope::Unrestricted, admin()).await;
    let did = webvh_subject_with(&elsewhere, vec![CTX.into()], true).await;
    let without = document_of(&elsewhere, &did).await;
    let (with, vm) = with_callers_key(&elsewhere, &did).await;
    let (status, body) = update_document(&elsewhere, &did, &with).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let before = log_of(&elsewhere, &did).await.unwrap();
    let (status, body) = update_document(&elsewhere, &did, &without).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = log_of(&elsewhere, &did).await.unwrap();
    assert!(after.starts_with(before.trim_end()) && after.trim() != before.trim());

    let w = world(AdminScope::Context, admin()).await;
    let (status, body) = import_log(&w, &before).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !vta_service::webvh_store::list_scid_identities(&w.ctx.state.webvh_ks)
            .await
            .unwrap()
            .is_empty()
    );
    let scid = vta_sdk::did_scid::scid_forms(&did).unwrap().0;
    for subject in [&did, &scid] {
        store_acl_entry(&w.ctx.acl_ks, &AclEntry::new(subject, Role::Admin, "test"))
            .await
            .unwrap();
    }
    vta_service::test_support::preload_as_at_start(&w.ctx.state).await;
    let fragment = vm.split_once('#').unwrap().1;
    assert_eq!(fragment, "another");
    for subject in [&did, &scid] {
        callers_key_is_not_a_method_of(&w, subject).await;
    }
}

/// Store `did`'s entry, of `contexts`, in place of none.
async fn give_entry(w: &World, did: &str, contexts: Vec<String>) {
    store_acl_entry(
        &w.ctx.acl_ks,
        &AclEntry::new(did, Role::Admin, "test").with_contexts(contexts),
    )
    .await
    .unwrap();
}

/// Name `did` in an approver set, and nobody else.
async fn name_approver(w: &World, did: &str) {
    name_approvers(w, vec![did.to_string()]).await;
}

/// The approver set `operators`, and no other.
pub(super) async fn name_approvers(w: &World, dids: Vec<String>) {
    use vta_service::policy::approvals::{DeclarativeModel, declarative_row};
    let model = DeclarativeModel {
        rules: Vec::new(),
        approver_sets: [("operators".to_string(), dids)].into_iter().collect(),
    };
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    vta_service::policy::storage::store_policy(
        &w.ctx.policy_ks,
        &declarative_row(&model, 1, &now, &now),
    )
    .await
    .unwrap();
}

/// A held DID is a subject under each name it has here, not under the one its
/// log is kept under alone.
#[tokio::test]
async fn an_entry_under_any_name_of_a_held_did_is_its_entry() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject_with(&w, vec![CTX.into()], true).await;
    let key = format!("{y}#key-0");
    export(&w, &key).await.unwrap();
    let mut named = document_of(&w, &y).await;
    named["alsoKnownAs"]
        .as_array_mut()
        .unwrap()
        .push(json!("did:web:other-name.example"));
    let (status, body) = update_document(&w, &y, &named).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (doc, _) = with_callers_key(&w, &y).await;

    for name in [
        "did:web:subject.example".to_string(),
        "did:web:Subject.Example".to_string(),
        vta_sdk::did_scid::scid_forms(&y).unwrap().0,
        "did:web:other-name.example".to_string(),
    ] {
        give_entry(&w, &name, vec![]).await;
        says_nothing_of_the_entry(&export(&w, &key).await.unwrap_err());
        let (status, body) = update_document(&w, &y, &doc).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {body}");
        // One the caller could write is no bar.
        give_entry(&w, &name, vec![CTX.into()]).await;
        export(&w, &key).await.unwrap();
        delete_acl_entry(&w.ctx.acl_ks, &name).await.unwrap();
    }
    give_entry(&w, "did:web:elsewhere.example", vec![]).await;
    export(&w, &key).await.unwrap();
}

/// What cannot be ruled out is a subject the key may act for.
#[tokio::test]
async fn a_subject_that_does_not_decode_holds_the_release() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let key = x_key(&w).await;
    export(&w, &key).await.unwrap();
    give_entry(&w, "did:jwk:not-a-jwk", vec![]).await;
    export(&w, &key).await.unwrap_err();
    give_entry(&w, "did:jwk:not-a-jwk", vec![CTX.into()]).await;
    export(&w, &key).await.unwrap();
}

/// A DID an approver set names decides tasks here, with an entry or without
/// one, and is held as the widest subject.
#[tokio::test]
async fn an_approver_is_a_subject_without_an_entry() {
    let w = world(AdminScope::Context, admin()).await;
    let key = x_key(&w).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    export(&w, &key).await.unwrap();
    name_approver(&w, &w.x).await;
    export(&w, &key).await.unwrap_err();
    delete_acl_entry(&w.ctx.acl_ks, &w.x).await.unwrap();
    says_nothing_of_the_entry(&export(&w, &key).await.unwrap_err());

    let y = webvh_subject(&w, vec![CTX.into()]).await;
    delete_acl_entry(&w.ctx.acl_ks, &y).await.unwrap();
    let (doc, _) = with_callers_key(&w, &y).await;
    name_approver(&w, &y).await;
    export(&w, &format!("{y}#key-0")).await.unwrap_err();
    let (status, body) = update_document(&w, &y, &doc).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    use_passkeys(&w).await;
    let (status, body) = enrol(&w, &y, &SoftAuthenticator::new(0x35)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

/// `acl/grant` of `did`, by the operator; the codes its answer warns with.
async fn grant_warnings(w: &World, did: &str) -> Vec<String> {
    let operator = super_admin_claims();
    let token = w.ctx.mint_token(&operator.did, "admin", vec![]).await;
    let mut doc = serde_json::from_value(unsigned(
        w,
        t::TASK_ACL_GRANT_0_3,
        &operator.did,
        json!({ "entry": {
            "subject": did, "role": "admin", "capabilities": { "scope": "ceiling" },
            "act": { "scope": "contexts", "contexts": [CTX] },
            "keys": { "scope": "all" }, "purposes": { "scope": "any" },
        }}),
    ))
    .unwrap();
    vta_service::test_support::sign_as_test_admin(&mut doc);
    let (status, body) = post(w, Some(&token), &serde_json::to_value(&doc).unwrap()).await;
    assert_eq!(status, StatusCode::OK, "grant: {body}");
    body["payload"]["ext"]["org.openvtc.subject-keys"]["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|w| w["code"].as_str().unwrap().to_string())
        .collect()
}

async fn exposure_rows(w: &World) -> usize {
    w.ctx
        .state
        .audit_ks
        .prefix_iter_raw("log:")
        .await
        .unwrap()
        .iter()
        .filter(|(_, raw)| String::from_utf8_lossy(raw).contains("subject.keys-exposed"))
        .count()
}

/// Whoever makes a DID a subject is told when a key of it left this VTA before,
/// or was not made here.
#[tokio::test]
async fn a_grant_says_when_the_subjects_keys_may_be_in_other_hands() {
    let w = world(AdminScope::Context, admin()).await;
    let bare = |did: String| async {
        let did = did;
        delete_acl_entry(&w.ctx.acl_ks, &did).await.unwrap();
        did
    };
    // Nobody but the granter has had a key of these.
    let clean = bare(webvh_subject(&w, vec![CTX.into()]).await).await;
    assert_eq!(grant_warnings(&w, &clean).await, Vec::<String>::new());
    assert_eq!(
        grant_warnings(
            &w,
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        )
        .await,
        Vec::<String>::new()
    );
    assert_eq!(exposure_rows(&w).await, 0);

    let released = bare(webvh_subject(&w, vec![CTX.into()]).await).await;
    export(&w, &format!("{released}#key-0")).await.unwrap();
    assert_eq!(grant_warnings(&w, &released).await, ["keyReleased"]);
    // The entry stands, and one written again says it again.
    assert!(
        get_acl_entry(&w.ctx.acl_ks, &released)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(grant_warnings(&w, &released).await, ["keyReleased"]);

    let key = x_key(&w).await;
    let x = bare(w.x.clone()).await;
    export(&w, &key).await.unwrap();
    assert_eq!(grant_warnings(&w, &x).await, ["keyReleased"]);

    let added = bare(webvh_subject(&w, vec![CTX.into()]).await).await;
    let (doc, _) = with_callers_key(&w, &added).await;
    let (status, body) = update_document(&w, &added, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(grant_warnings(&w, &added).await, ["keyFromElsewhere"]);
    // Under another name of it too.
    assert_eq!(
        grant_warnings(&w, &vta_sdk::did_scid::scid_forms(&added).unwrap().0).await,
        ["keyFromElsewhere"]
    );
    assert_eq!(exposure_rows(&w).await, 5);
}

/// Raw bytes signed as a derived identity prove nothing else for it.
#[tokio::test]
async fn a_signature_over_raw_bytes_is_no_proof_of_a_document() {
    use sha2::Digest;
    let w = world(
        AdminScope::Context,
        AclEntry::new(caller(), Role::Admin, "test"),
    )
    .await;
    let ask = |bytes: &[u8]| {
        json!({
            "keyType": "ed25519", "derivationPath": "m/26'/9'/0'",
            "payload": URL_SAFE_NO_PAD.encode(bytes), "algorithm": "EdDSA",
        })
    };
    let (status, body) = as_caller(&w, t::TASK_KEYS_DERIVE_AND_SIGN_0_1, ask(b"x")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mb = body["payload"]["publicKey"].as_str().unwrap().to_string();
    let did = format!("did:key:{mb}");
    give_entry(&w, &did, vec![]).await;

    let mut doc = authenticate_doc(&w, &did).await;
    let mut proof = json!({
        "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
        "created": doc["issuedAt"], "verificationMethod": format!("{did}#{mb}"),
        "proofPurpose": "authentication",
    });
    let jcs = |v: &Value| sha2::Sha256::digest(serde_json_canonicalizer::to_vec(v).unwrap());
    let hashes = [jcs(&proof).as_slice(), jcs(&doc).as_slice()].concat();
    let (_, body) = as_caller(&w, t::TASK_KEYS_DERIVE_AND_SIGN_0_1, ask(&hashes)).await;
    let signature = URL_SAFE_NO_PAD
        .decode(body["payload"]["signature"].as_str().unwrap())
        .unwrap();
    proof["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, signature));
    doc["proof"] = proof;
    let (status, body) = post(&w, None, &doc).await;
    assert_ne!(status, StatusCode::OK, "{body}");
}

/// A backup holds every subject's keys, and a restore writes every entry.
#[tokio::test]
async fn a_backup_and_a_restore_need_an_administrator_not_narrowed() {
    let whole = || AclEntry::new(caller(), Role::Admin, "test");
    let w = world(AdminScope::Context, whole()).await;
    let ask = async |entry: AclEntry| {
        store_acl_entry(&w.ctx.acl_ks, &entry).await.unwrap();
        let mut out = Vec::new();
        for (task, payload) in [
            (
                t::TASK_BACKUP_INITIATE_EXPORT_1_1,
                json!({ "algorithm": "stream", "password": "a long enough password" }),
            ),
            (
                t::TASK_BACKUP_INITIATE_IMPORT_1_1,
                json!({ "algorithm": "stream", "expectedSizeBytes": 10, "expectedSha256": "00".repeat(32) }),
            ),
            (
                t::TASK_BACKUP_FINALIZE_IMPORT_1_1,
                json!({
                    "bundleId": uuid::Uuid::new_v4().to_string(),
                    "password": "a long enough password", "confirm": true,
                }),
            ),
        ] {
            let (_, body) = as_caller(&w, task, payload).await;
            let text = body.to_string();
            assert!(!text.contains("malformed"), "{task}: {text}");
            out.push(text.contains("not open to this caller"));
        }
        out
    };
    let mut expiring = whole();
    expiring.expires_at = Some(vti_common::auth::session::now_epoch() + 3600);
    let mut filtered = whole();
    filtered.allowed_keys = Some(["k".to_string()].into());
    for (what, entry) in [("expiry", expiring), ("key filter", filtered)] {
        assert_eq!(ask(entry).await, [true; 3], "{what}");
    }
    assert_eq!(ask(whole()).await, [false; 3]);
}

/// A room's anchor is a service entry beside the document this VTA resolves:
/// it is not held to the room DID's own entry, unless that document would bring
/// a key in.
#[tokio::test]
#[ignore = "an anchor needs a log with witnesses, which every update refuses until their proofs can be collected"]
async fn a_rooms_anchor_is_held_to_its_entry_only_with_a_key() {
    use vta_service::operations::room_anchor::{Anchor, publish};
    use vti_common::error::AppError;
    let w = world(AdminScope::Context, admin()).await;
    let room = webvh_subject(&w, vec![]).await;
    let (status, body) = as_caller(
        &w,
        t::TASK_WEBVH_DIDS_UPDATE_1_1,
        json!({ "did": room, "witnesses": { "threshold": 1, "witnesses": [{ "id": caller() }] } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let claims = vta_service::auth::AuthClaims {
        did: caller(),
        role: Role::Admin,
        allowed_contexts: vec![CTX.into()],
        ..super_admin_claims()
    };
    let anchor = || Anchor {
        epoch: 1,
        epoch_authenticator: vec![1; 32],
        head_version: 1,
        data_commitment: None,
        record_count: None,
    };
    let refused = async || {
        let done = publish(&w.ctx.state, &claims, &room, "", anchor()).await;
        matches!(done, Err(AppError::Forbidden(_)))
    };
    resolves_to_head(&w, &room).await;
    assert!(!refused().await);
    assert_eq!(refusals(&w).await, 0);

    let (doc, _) = with_callers_key(&w, &room).await;
    let mut resolver = w.ctx.state.did_resolver.clone().unwrap();
    resolver
        .add_did_document(&room, serde_json::from_value(doc).unwrap())
        .await;
    assert!(refused().await);
}

/// The seed of an administrator of the context "filler" alone.
const NEIGHBOUR: u8 = 0x62;
const NEIGHBOURS: &str = "filler";

/// A request the administrator of another context makes.
async fn as_neighbour(w: &World, type_uri: &str, payload: Value) -> (StatusCode, Value) {
    let me = vta_service::test_support::did_for_seed(NEIGHBOUR).0;
    if get_acl_entry(&w.ctx.acl_ks, &me).await.unwrap().is_none() {
        give_entry(w, &me, vec![NEIGHBOURS.into()]).await;
    }
    let token = w
        .ctx
        .mint_token(&me, "admin", vec![NEIGHBOURS.into()])
        .await;
    let mut doc = serde_json::from_value(unsigned(w, type_uri, &me, payload)).unwrap();
    sign_as_for(NEIGHBOUR, "authentication", &mut doc);
    post(w, Some(&token), &serde_json::to_value(&doc).unwrap()).await
}

async fn neighbour_grants(w: &World, subject: &str) -> (StatusCode, Value) {
    as_neighbour(
        w,
        t::TASK_ACL_GRANT_0_3,
        json!({ "entry": {
            "subject": subject, "role": "reader", "capabilities": { "scope": "ceiling" },
            "act": { "scope": "contexts", "contexts": [NEIGHBOURS] },
            "keys": { "scope": "all" }, "purposes": { "scope": "any" },
        }}),
    )
    .await
}

/// A `did:webvh` the neighbour made in its own context.
async fn neighbours_did(w: &World) -> String {
    let (status, body) = as_neighbour(
        w,
        t::TASK_WEBVH_DIDS_CREATE_1_2,
        json!({
            "contextId": NEIGHBOURS, "url": "https://neighbour.example/", "setPrimary": false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["payload"]["did"].as_str().unwrap().to_string()
}

/// `did`'s keys are released, its document changed and a document signed as it.
async fn administered(w: &World, did: &str, when: &str) {
    export(w, &format!("{did}#key-0"))
        .await
        .unwrap_or_else(|e| panic!("{when}: release: {e}"));
    export(w, &x_key(w).await)
        .await
        .unwrap_or_else(|e| panic!("{when}: another key's release: {e}"));
    let (doc, _) = with_callers_key(w, did).await;
    let (status, body) = update_document(w, did, &doc).await;
    assert_eq!(status, StatusCode::OK, "{when}: change: {body}");
    let (status, body) = as_caller(
        w,
        t::TASK_KEYS_SIGN_DOCUMENT_0_1,
        json!({
            "keyId": format!("{did}#key-0"), "document": authenticate_doc(w, did).await,
            "proofPurpose": "authentication",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{when}: signature: {body}");
}

/// What another context's administrator says of a DID or a key of this one, in a
/// document, a log or an entry of its own, holds nothing here back.
#[tokio::test]
async fn another_contexts_claims_hold_nothing_back() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    administered(&w, &y, "before").await;

    // Its document says it is also the DIDs of this context, and lists their keys.
    let z = neighbours_did(&w).await;
    let mut document = document_of(&w, &z).await;
    let theirs = document_of(&w, &y).await;
    document["alsoKnownAs"] = json!([y, w.x]);
    for (n, key) in [
        theirs["verificationMethod"][0]["publicKeyMultibase"].clone(),
        json!(w.x.strip_prefix("did:key:").unwrap()),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("{z}#claimed-{n}");
        document["authentication"]
            .as_array_mut()
            .unwrap()
            .push(json!(id));
        document["verificationMethod"].as_array_mut().unwrap().push(
            json!({ "id": id, "type": "Multikey", "controller": z, "publicKeyMultibase": key }),
        );
    }
    let (status, body) = as_neighbour(
        &w,
        t::TASK_WEBVH_DIDS_UPDATE_1_1,
        json!({ "did": z, "document": document }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = neighbour_grants(&w, &z).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    administered(&w, &y, "a document that claims them").await;

    // A DID of its own that carries a key of this context among others. It is
    // not granted one now; an entry may be there from before.
    let peer = format!(
        "did:peer:2.V{}.V{}",
        w.x.strip_prefix("did:key:").unwrap(),
        vta_service::test_support::did_for_seed(NEIGHBOUR)
            .0
            .strip_prefix("did:key:")
            .unwrap()
    );
    let (status, body) = neighbour_grants(&w, &peer).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    give_entry(&w, &peer, vec![NEIGHBOURS.into()]).await;
    administered(&w, &y, "a did:peer that carries one").await;

    // A log of its own that this VTA cannot read.
    vta_service::webvh_store::store_did_log(&w.ctx.state.webvh_ks, &z, "not a log")
        .await
        .unwrap();
    administered(&w, &y, "a document that cannot be read").await;

    // An entry with authority here does: whoever wrote it has it too.
    give_entry(&w, &z, vec![]).await;
    export(&w, &x_key(&w).await).await.unwrap_err();
}

/// Nor does a subject whose keys cannot be read; and none is granted anew.
#[tokio::test]
async fn a_subject_that_does_not_decode_is_of_its_contexts_alone() {
    const SHORT: &str = "did:peer:4zQmd8CpeFPci817KDsbSAKWcXAE2mjvCQSasRewvbSF54Bd";
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    let (status, body) = neighbour_grants(&w, SHORT).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    // One granted before.
    give_entry(&w, SHORT, vec![NEIGHBOURS.into()]).await;
    administered(&w, &y, "with a short did:peer:4").await;
    give_entry(&w, SHORT, vec![]).await;
    export(&w, &x_key(&w).await).await.unwrap_err();
}

/// A key a held document lists acts for that DID wherever the entry reaches, as
/// long as both are kept in one context.
#[tokio::test]
async fn a_key_listed_in_its_own_context_acts_for_the_did() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    let mut document = document_of(&w, &y).await;
    let id = format!("{y}#x");
    document["authentication"]
        .as_array_mut()
        .unwrap()
        .push(json!(id));
    document["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "id": id, "type": "Multikey", "controller": y,
            "publicKeyMultibase": w.x.strip_prefix("did:key:").unwrap() }));
    let (status, body) = update_document(&w, &y, &document).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let key = x_key(&w).await;
    export(&w, &key).await.unwrap();
    // An entry of another context, which the caller could not write.
    give_entry(&w, &y, vec![NEIGHBOURS.into()]).await;
    export(&w, &key).await.unwrap_err();
}

/// The other way round: what this side states of a DID or a key does hold it to
/// an entry of another context alone, which the caller could not write.
#[tokio::test]
async fn what_the_keys_own_side_states_holds_it_to_another_contexts_entry() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    let key = format!("{y}#key-0");

    // A name its own document states, and the forms of its identifier.
    const ALIAS: &str = "did:web:other-name.example";
    let mut document = document_of(&w, &y).await;
    document["alsoKnownAs"] = json!([ALIAS]);
    let (status, body) = update_document(&w, &y, &document).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (changed, _) = with_callers_key(&w, &y).await;
    for name in [
        ALIAS.to_string(),
        vta_sdk::did_scid::scid_forms(&y).unwrap().0,
        y.clone(),
    ] {
        give_entry(&w, &name, vec![NEIGHBOURS.into()]).await;
        export(&w, &key).await.unwrap_err();
        let (status, body) = update_document(&w, &y, &changed).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {body}");
        let (status, body) = delete(&w, &y).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {body}");
        delete_acl_entry(&w.ctx.acl_ks, &name).await.unwrap();
    }
    export(&w, &key).await.unwrap();

    // A key named for a DID whose record is in the other context.
    let ks = &w.ctx.state.webvh_ks;
    let mut record = vta_service::webvh_store::get_did(ks, &y)
        .await
        .unwrap()
        .unwrap();
    record.context_id = NEIGHBOURS.into();
    vta_service::webvh_store::store_did(ks, &record)
        .await
        .unwrap();
    export(&w, &key).await.unwrap();
    give_entry(&w, &y, vec![NEIGHBOURS.into()]).await;
    export(&w, &key).await.unwrap_err();
}

/// A document of this context that cannot be read could list any key here.
#[tokio::test]
async fn an_unread_document_holds_the_keys_of_its_own_context() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    let key = x_key(&w).await;
    vta_service::webvh_store::store_did_log(&w.ctx.state.webvh_ks, &y, "not a log")
        .await
        .unwrap();
    export(&w, &key).await.unwrap();
    give_entry(&w, &y, vec![NEIGHBOURS.into()]).await;
    export(&w, &key).await.unwrap_err();
}

pub(super) async fn delete(w: &World, did: &str) -> (StatusCode, Value) {
    as_caller(w, t::TASK_WEBVH_DIDS_DELETE_1_0, json!({ "did": did })).await
}

/// A DID takes its entry with it, so it is deleted with authority over that.
#[tokio::test]
async fn a_subjects_did_is_deleted_with_authority_over_its_entry() {
    let (did, log) = a_log_from_elsewhere().await;
    let w = world(AdminScope::Context, admin()).await;
    let (status, body) = import_log(&w, &log).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let y = webvh_subject(&w, vec![]).await;
    // Not the context's own DID, which is not deleted from under it.
    let contexts = &w.ctx.contexts_ks;
    let mut context = vta_service::contexts::get_context(contexts, CTX)
        .await
        .unwrap()
        .unwrap();
    context.did = None;
    vta_service::contexts::store_context(contexts, &context)
        .await
        .unwrap();
    let scid = vta_sdk::did_scid::scid_forms(&did).unwrap().0;
    for (did, subject) in [(&did, &did), (&did, &scid), (&y, &y)] {
        give_entry(&w, subject, vec![]).await;
        let before = refusals(&w).await;
        let (status, body) = delete(&w, did).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{subject}: {body}");
        says_nothing_of_the_entry(&body.to_string());
        assert_eq!(refusals(&w).await, before + 1);
        assert!(
            get_acl_entry(&w.ctx.acl_ks, subject)
                .await
                .unwrap()
                .is_some()
        );
        assert!(log_of(&w, did).await.is_some());
        if did != subject {
            delete_acl_entry(&w.ctx.acl_ks, subject).await.unwrap();
        }
    }
    for did in [&did, &y] {
        set_contexts(&w, did, vec![CTX.into()]).await;
        let (status, body) = delete(&w, did).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(get_acl_entry(&w.ctx.acl_ks, did).await.unwrap().is_none());
    }
}

/// Nor with its context, and an entry that approves elsewhere stays too.
#[tokio::test]
async fn a_context_is_deleted_with_authority_over_the_entries_that_go_with_it() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let y = webvh_subject(&w, vec![]).await;
    let delete_context = || {
        as_caller(
            &w,
            t::TASK_CONTEXTS_DELETE_1_2,
            json!({ "id": CTX, "force": true, "abandonHostCopies": true }),
        )
    };
    let (status, body) = delete_context().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(get_acl_entry(&w.ctx.acl_ks, &y).await.unwrap().is_some());
    assert!(log_of(&w, &y).await.is_some());

    set_contexts(&w, &y, vec![CTX.into()]).await;
    const APPROVER: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    store_acl_entry(
        &w.ctx.acl_ks,
        &AclEntry::new(APPROVER, Role::Reader, "test")
            .with_contexts(vec![CTX.into()])
            .with_approve_scope(vti_common::acl::ApproveScope::All),
    )
    .await
    .unwrap();
    let (status, body) = delete_context().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(log_of(&w, &y).await.is_some());
    delete_acl_entry(&w.ctx.acl_ks, APPROVER).await.unwrap();
    let (status, body) = delete_context().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(get_acl_entry(&w.ctx.acl_ks, &y).await.unwrap().is_none());
}

/// A deleted DID is gone, and can be brought in again; so can one an earlier
/// version deleted, which left its log.
#[tokio::test]
async fn a_deleted_did_is_imported_again() {
    let (did, log) = a_log_from_elsewhere().await;
    let w = world(AdminScope::Context, admin()).await;
    let ks = &w.ctx.state.webvh_ks;
    for _ in 0..2 {
        let (status, body) = import_log(&w, &log).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        vta_service::webvh_store::set_published_version(ks, &did, "9-QmOld")
            .await
            .unwrap();
        let (status, body) = delete(&w, &did).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(log_of(&w, &did).await, None);
    }
    vta_service::webvh_store::store_did_log(ks, &did, &log)
        .await
        .unwrap();
    vta_service::webvh_store::set_published_version(ks, &did, "9-QmOld")
        .await
        .unwrap();
    let (status, body) = import_log(&w, &log).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        vta_service::webvh_store::get_published_version(ks, &did)
            .await
            .unwrap(),
        None
    );
}

/// The keys that sign a DID's log outlive its record here, and are found by the
/// DID alone. An import into another context has no use of them.
#[tokio::test]
async fn an_import_does_not_update_with_another_contexts_keys() {
    let w = world(AdminScope::Context, admin()).await;
    let y = neighbours_did(&w).await;
    let log = log_of(&w, &y).await.unwrap();
    let (status, body) = as_neighbour(&w, t::TASK_WEBVH_DIDS_DELETE_1_0, json!({ "did": y })).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = import_log(&w, &log).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let imported = log_of(&w, &y).await;
    let (doc, _) = with_callers_key(&w, &y).await;
    let (status, body) = update_document(&w, &y, &doc).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(log_of(&w, &y).await, imported);
    give_entry(&w, &y, vec![NEIGHBOURS.into()]).await;
    callers_key_is_not_a_method_of(&w, &y).await;

    // In the context the keys are of, it is updated as before.
    delete_acl_entry(&w.ctx.acl_ks, &y).await.unwrap();
    let (status, body) = delete(&w, &y).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = as_neighbour(
        &w,
        t::TASK_WEBVH_DIDS_CREATE_1_2,
        json!({
            "contextId": NEIGHBOURS, "url": "https://neighbour.example/", "didLog": log,
            "setPrimary": false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (doc, _) = with_callers_key(&w, &y).await;
    let (status, body) = as_neighbour(
        &w,
        t::TASK_WEBVH_DIDS_UPDATE_1_1,
        json!({ "did": y, "document": doc }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The audit log says who brought a log in, of which DID and where to.
#[tokio::test]
async fn an_import_is_in_the_audit_log() {
    let (did, log) = a_log_from_elsewhere().await;
    let w = world(AdminScope::Context, admin()).await;
    let (status, body) = import_log(&w, &log).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = w.ctx.state.audit_ks.prefix_iter_raw("log:").await.unwrap();
    let row = rows
        .iter()
        .filter_map(|(_, raw)| serde_json::from_slice::<Value>(raw).ok())
        .find(|row| row.to_string().contains("source=didLog"))
        .expect("a row of the import");
    for (member, expected) in [
        ("/event/data/action", "did.create"),
        ("/event/data/outcome", "success"),
        ("/event/data/contextId", CTX),
        ("/actor_did_plain", &caller()),
        ("/target_did_plain", &did),
    ] {
        assert_eq!(row.pointer(member), Some(&json!(expected)), "{row}");
    }
}

/// An import keeps the log it verified, not the text of it.
#[tokio::test]
async fn an_imported_log_is_kept_as_it_was_verified() {
    let (did, log) = a_log_from_elsewhere().await;
    let forged: Value = serde_json::from_str(&unverifiable_log(&log, &did, &did).await).unwrap();
    let twice = log
        .trim()
        .replacen('{', &format!("{{\"state\":{},", forged["state"]), 1);
    // Two DIDs made in the same second at one address are one.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let w = world(AdminScope::Context, admin()).await;
    let (status, body) = import_log(&w, &twice).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let kept = log_of(&w, &did).await.unwrap();
    assert_eq!(kept.matches("\"state\"").count(), 1);
    assert_eq!(body["payload"]["logEntry"], json!(kept));
    let document = document_of(&w, &did).await;
    assert_eq!(document["authentication"], forged_less_one(&forged));
}

/// The relationships of a forged state without the last, the one added to it.
fn forged_less_one(forged: &Value) -> Value {
    let mut authentication = forged["state"]["authentication"]
        .as_array()
        .unwrap()
        .clone();
    authentication.pop();
    json!(authentication)
}

/// A grant tells its granter nothing of what another context keeps.
#[tokio::test]
async fn a_grant_says_nothing_of_another_contexts_keys() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    delete_acl_entry(&w.ctx.acl_ks, &y).await.unwrap();
    export(&w, &format!("{y}#key-0")).await.unwrap();
    let (doc, _) = with_callers_key(&w, &y).await;
    let (status, body) = update_document(&w, &y, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = exposure_rows(&w).await;
    let (status, body) = neighbour_grants(&w, &y).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.to_string().contains("subject-keys"), "{body}");
    assert_eq!(exposure_rows(&w).await, rows + 1);
}

/// What lasts, for all of this VTA, is not a narrowed administrator's to write.
#[tokio::test]
async fn what_reaches_all_of_this_vta_needs_an_administrator_not_narrowed() {
    use vta_service::policy::approvals::{DeclarativeModel, declarative_row};
    let model = DeclarativeModel {
        rules: Vec::new(),
        approver_sets: [("operators".to_string(), vec![caller()])]
            .into_iter()
            .collect(),
    };
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let row = serde_json::to_value(declarative_row(&model, 1, &now, &now)).unwrap();
    let mut policy = json!({});
    for member in [
        "id",
        "name",
        "description",
        "module",
        "appliesTo",
        "priority",
        "enabled",
        "ext",
    ] {
        if let Some(value) = row.get(member).filter(|v| !v.is_null()) {
            policy[member] = value.clone();
        }
    }
    let template: Value = {
        let mut template = serde_json::to_value(
            vta_sdk::did_templates::load_embedded("didcomm-mediator").unwrap(),
        )
        .unwrap();
        template["name"] = json!("of-all");
        template
    };
    let tasks = [
        (t::TASK_POLICY_UPSERT_0_3, policy.clone()),
        (t::TASK_POLICY_DELETE_0_1, json!({ "id": policy["id"] })),
        (
            t::TASK_CONSENT_DECISION_1_0,
            json!({
                "subject": { "platform": "matrix", "conversationRef": "!room:example",
                    "kind": "dm", "agent": caller() },
                "effect": "allow",
            }),
        ),
        (
            t::TASK_DID_TEMPLATES_CREATE_3_1,
            json!({ "template": template }),
        ),
        (
            t::TASK_DID_TEMPLATES_UPDATE_3_1,
            json!({ "name": "of-all", "template": template }),
        ),
        (
            t::TASK_DID_TEMPLATES_DELETE_2_0,
            json!({ "name": "of-all" }),
        ),
    ];

    let unrestricted = AclEntry::new(caller(), Role::Admin, "test");
    let w = world(AdminScope::Unrestricted, unrestricted).await;
    for narrow in ["keys", "expiry"] {
        let mut me = AclEntry::new(caller(), Role::Admin, "test");
        match narrow {
            "keys" => me.allowed_keys = Some(["k".to_string()].into()),
            _ => me.expires_at = Some(vti_common::auth::session::now_epoch() + 3600),
        }
        store_acl_entry(&w.ctx.acl_ks, &me).await.unwrap();
        for (task, payload) in &tasks {
            let before = refusals(&w).await;
            let (status, body) = as_caller(&w, task, payload.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{narrow} {task}: {body}");
            assert_eq!(refusals(&w).await, before + 1, "{task}: {body}");
        }
        let named = vta_service::policy::approvals::load(&w.ctx.state.policy_ks)
            .await
            .unwrap()
            .approver_sets;
        assert!(named.is_empty(), "{named:?}");
    }
    store_acl_entry(&w.ctx.acl_ks, &AclEntry::new(caller(), Role::Admin, "test"))
        .await
        .unwrap();
    for (task, payload) in [0, 2, 3, 4, 5, 1].map(|n| &tasks[n]) {
        let (status, body) = as_caller(&w, task, payload.clone()).await;
        assert_eq!(status, StatusCode::OK, "{task}: {body}");
    }
}

/// The caller asks for a did:webvh of its own in `context`, with a key named
/// for its signing key or without.
async fn own_did(
    w: &World,
    context: &str,
    url: &str,
    signing: Option<&str>,
) -> (StatusCode, Value) {
    let mut payload = json!({ "contextId": context, "url": url, "setPrimary": false });
    if let Some(key) = signing {
        payload["signingKeyId"] = json!(key);
    }
    as_caller(w, t::TASK_WEBVH_DIDS_CREATE_1_2, payload).await
}

/// The operations that hold the config for reading ask whose authority a DID is.
/// That reads no config: behind a writer that waits it would block for good.
#[tokio::test]
async fn a_config_change_that_waits_blocks_no_check() {
    let (did, log) = a_log_from_elsewhere().await;
    let w = world(AdminScope::Context, admin()).await;
    use_passkeys(&w).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    let config = std::sync::Arc::downgrade(&w.ctx.state.config);
    let writer = tokio::spawn(async move {
        while let Some(config) = config.upgrade() {
            drop(config.write().await);
            tokio::task::yield_now().await;
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let (status, body) = import_log(&w, &log).await;
        assert_eq!(status, StatusCode::OK, "import: {body}");
        let (status, body) = enrol(&w, &y, &SoftAuthenticator::new(0x72)).await;
        assert_eq!(status, StatusCode::OK, "enrol: {body}");
        let (status, body) = own_did(&w, CTX, "https://waits.example/", None).await;
        assert_eq!(status, StatusCode::OK, "create: {body}");
        export(&w, &format!("{y}#key-0")).await.unwrap();
        let (status, body) = delete(&w, &did).await;
        assert_eq!(status, StatusCode::OK, "delete: {body}");
    })
    .await
    .expect("a check waited for the config");
    writer.abort();
}

/// A key is found, and answers for its DID's entry, by the name it is stored
/// under. No administrator gives it another.
#[tokio::test]
async fn a_did_documents_key_keeps_the_name_it_is_stored_under() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![NEIGHBOURS.into()]).await;
    let key = format!("{y}#key-0");
    // The DID's record is of another context than its key.
    let ks = &w.ctx.state.webvh_ks;
    let mut record = vta_service::webvh_store::get_did(ks, &y)
        .await
        .unwrap()
        .unwrap();
    record.context_id = NEIGHBOURS.into();
    vta_service::webvh_store::store_did(ks, &record)
        .await
        .unwrap();
    export(&w, &key).await.unwrap_err();

    let (status, body) = as_caller(
        &w,
        t::TASK_KEYS_RENAME_0_1,
        json!({ "keyId": key, "newKeyId": "plain" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    export(&w, "plain").await.unwrap_err();

    // Nor by listing the key in a document of its own.
    let public = document_of(&w, &y).await["verificationMethod"][0]["publicKeyMultibase"].clone();
    let (status, body) = own_did(&w, CTX, "https://mine.example/", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mine = body["payload"]["did"].as_str().unwrap().to_string();
    let mut doc = document_of(&w, &mine).await;
    let id = format!("{mine}#theirs");
    doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "id": id, "type": "Multikey", "controller": mine,
            "publicKeyMultibase": public }));
    doc["authentication"]
        .as_array_mut()
        .unwrap()
        .push(json!(id));
    let (status, body) = update_document(&w, &mine, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = as_caller(
        &w,
        t::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0,
        json!({ "did": mine }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["moved"], json!([]), "{body}");
    assert_eq!(body["payload"]["unmatched"], json!([id]), "{body}");
    export(&w, &id).await.unwrap_err();
    export(&w, &key).await.unwrap_err();
}

/// A key of a context below is not recorded again in one above, and stays the
/// subject's where it is.
#[tokio::test]
async fn a_key_is_not_copied_out_of_its_context() {
    let child = format!("{CTX}/child");
    for contexts in [
        vec![NEIGHBOURS.to_string()],
        vec![child.clone(), NEIGHBOURS.to_string()],
    ] {
        let w = world_in(&child, AdminScope::Context, admin()).await;
        let (status, body) = own_did(&w, &child, "https://subject.example/", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let y = body["payload"]["did"].as_str().unwrap().to_string();
        give_entry(&w, &y, contexts).await;
        let key = format!("{y}#key-0");
        export(&w, &key).await.unwrap_err();
        let (status, body) = own_did(&w, CTX, "https://mine.example/", Some(&key)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
}

/// A subject that is a did:peer of a key kept here holds that key to its entry.
#[tokio::test]
async fn a_did_peer_subject_holds_its_keys_to_its_entry() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let (other, _) = vta_service::test_support::did_for_seed(0x44);
    let multikey = |did: &str| did.strip_prefix("did:key:").unwrap().to_string();
    let peer = format!("did:peer:2.V{}.V{}", multikey(&w.x), multikey(&other));
    for (contexts, released) in [
        (vec![], false),
        (vec![CTX.to_string()], true),
        (vec![CTX.to_string(), NEIGHBOURS.to_string()], false),
    ] {
        give_entry(&w, &peer, contexts.clone()).await;
        let key = export(&w, &x_key(&w).await).await;
        assert_eq!(key.is_ok(), released, "{contexts:?}: {key:?}");
    }
}

/// A key kept in a context the granter does not administer is not made a
/// subject by it, under any DID that is or carries the key. The keys stay with
/// their own administrator, who may still make them one.
#[tokio::test]
async fn another_contexts_key_is_not_made_a_subject() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    let multikey = document_of(&w, &y).await["verificationMethod"][0]["publicKeyMultibase"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = as_neighbour(
        &w,
        t::TASK_WEBVH_DIDS_CREATE_1_2,
        json!({ "contextId": NEIGHBOURS, "url": "https://n.example/", "setPrimary": false,
            "signingKeyId": format!("{y}#key-0") }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = as_neighbour(
        &w,
        t::TASK_WEBVH_DIDS_CREATE_1_2,
        json!({ "contextId": NEIGHBOURS, "url": "https://subject.example/",
            "didLog": log_of(&w, &y).await.unwrap(), "setPrimary": false }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let x = w.x.clone();
    delete_acl_entry(&w.ctx.acl_ks, &x).await.unwrap();
    for name in [
        x.clone(),
        format!("did:key:{multikey}"),
        format!("did:peer:0{multikey}"),
        format!("did:peer:2.V{multikey}"),
    ] {
        let (status, body) = neighbour_grants(&w, &name).await;
        assert!(!status.is_success(), "{name}: {body}");
        assert!(!body.to_string().contains(CTX), "{body}");
        assert!(get_acl_entry(&w.ctx.acl_ks, &name).await.unwrap().is_none());
        export(&w, &format!("{y}#key-0")).await.unwrap();
        export(&w, &x_key(&w).await).await.unwrap();
    }
    // An administrator of the key's own context may grant it an entry there.
    let (status, body) = as_caller(
        &w,
        t::TASK_ACL_GRANT_0_3,
        json!({ "entry": {
            "subject": x, "role": "reader", "capabilities": { "scope": "ceiling" },
            "act": { "scope": "contexts", "contexts": [CTX] }, "keys": { "scope": "all" },
            "purposes": { "scope": "any" } } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A DID made here with a signing key alone is this VTA's own: with a passkey
/// enrolled it is known after a start. The same log brought in with an import
/// is not.
#[tokio::test]
async fn a_did_with_a_signing_key_alone_is_known_after_a_start() {
    let w = world(AdminScope::Context, admin()).await;
    let (status, body) = as_caller(
        &w,
        t::TASK_KEYS_CREATE_0_1,
        json!({ "keyType": "ed25519", "keyId": "mine", "contextId": CTX }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = own_did(&w, CTX, "https://alone.example/", Some("mine")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let did = body["payload"]["did"].as_str().unwrap().to_string();
    use_passkeys(&w).await;
    let (status, body) = enrol(&w, &did, &SoftAuthenticator::new(0x71)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ks = &w.ctx.state.webvh_ks;
    let record = vta_service::webvh_store::get_did(ks, &did).await.unwrap();
    assert_eq!(record.unwrap().next_fragment_id, 1);

    known_after_a_start(&w, &did, true).await;
    // Brought in before imports were recorded, later than it was made here.
    let mut record = vta_service::webvh_store::get_did(ks, &did)
        .await
        .unwrap()
        .unwrap();
    let made = record.created_at;
    record.created_at = made + std::time::Duration::from_secs(3600);
    vta_service::webvh_store::store_did(ks, &record)
        .await
        .unwrap();
    known_after_a_start(&w, &did, false).await;
    record.created_at = made;
    vta_service::webvh_store::store_did(ks, &record)
        .await
        .unwrap();
    known_after_a_start(&w, &did, true).await;
    // And one recorded as brought in.
    vta_service::webvh_store::mark_imported(ks, &did)
        .await
        .unwrap();
    known_after_a_start(&w, &did, false).await;
}

/// A stored log that a key of another context signed is not used at a start,
/// whatever else the record says and whichever of the DID's key records are left.
#[tokio::test]
async fn a_log_another_context_added_to_is_not_used_after_a_start() {
    use vta_service::operations::did_webvh::log_check;
    use vta_service::webvh_store as store;
    for (key_made_here, realigned, deleted) in [
        (false, false, false),
        (false, false, true),
        (false, true, false),
        (false, true, true),
        (true, true, false),
        (true, true, true),
    ] {
        let case = format!("made here {key_made_here}, realigned {realigned}, deleted {deleted}");
        let w = world(AdminScope::Context, admin()).await;
        let (webvh, keys) = (&w.ctx.state.webvh_ks, &w.ctx.state.keys_ks);
        let y = neighbours_did(&w).await;
        known_after_a_start(&w, &y, true).await;
        let (mut doc, _) = with_callers_key(&w, &y).await;
        if key_made_here {
            let (status, body) = as_caller(
                &w,
                t::TASK_KEYS_CREATE_0_1,
                json!({ "keyType": "ed25519", "keyId": "mine", "contextId": CTX }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let mine: vta_sdk::keys::KeyRecord = keys
                .get(vta_service::keys::store_key("mine"))
                .await
                .unwrap()
                .unwrap();
            let methods = doc["verificationMethod"].as_array_mut().unwrap();
            methods.last_mut().unwrap()["publicKeyMultibase"] = json!(mine.public_key);
        }
        // The entry the earlier version signed for the caller is this one: it
        // took the same key, which only the neighbour's update uses now.
        let (status, body) = as_neighbour(
            &w,
            t::TASK_WEBVH_DIDS_UPDATE_1_1,
            json!({ "did": y, "document": doc }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{case}: {body}");
        // And this the record its import left.
        let mut record = store::get_did(webvh, &y).await.unwrap().unwrap();
        record.context_id = CTX.into();
        record.server_id = "serverless".into();
        record.mnemonic = String::new();
        record.next_fragment_id = 1;
        record.created_at += std::time::Duration::from_secs(1);
        store::store_did(webvh, &record).await.unwrap();
        if deleted {
            for n in 0..4 {
                keys.remove(vta_service::keys::store_key(&format!("{y}#key-{n}")))
                    .await
                    .unwrap();
            }
        }
        if realigned {
            let (status, body) = as_caller(
                &w,
                t::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0,
                json!({ "did": y, "dryRun": false }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{case}: {body}");
            let record = store::get_did(webvh, &y).await.unwrap().unwrap();
            assert!(record.next_fragment_id > 1, "{case}");
        }
        give_entry(&w, &y, vec![NEIGHBOURS.into()]).await;

        known_after_a_start(&w, &y, false).await;
        callers_key_is_not_a_method_of(&w, &y).await;
        let contexts = &w.ctx.contexts_ks;
        let findings = log_check::check_stored_logs(webvh, keys, contexts)
            .await
            .unwrap();
        let finding = findings.iter().find(|f| f.did == y).expect("a finding");
        assert!(finding.failed(), "{case}: {finding:?}");
        assert!(
            log_check::joined(&finding.problems).contains(NEIGHBOURS),
            "{case}: {finding:?}"
        );
    }
}

/// The same, of what an earlier version stored. Its update left the key that
/// signs the next entry in the context that imported the log.
#[tokio::test]
async fn a_log_the_last_release_let_another_context_add_to_is_not_used() {
    use super::older_release_rows::ROWS;
    use vta_service::operations::did_webvh::log_check;
    let w = world(AdminScope::Context, admin()).await;
    let (webvh, keys) = (&w.ctx.state.webvh_ks, &w.ctx.state.keys_ks);
    for (keyspace, key, value) in ROWS {
        let ks = if *keyspace == "webvh" { webvh } else { keys };
        ks.insert_raw(*key, value.as_bytes().to_vec())
            .await
            .unwrap();
    }
    let y = ROWS
        .iter()
        .find_map(|(_, key, _)| key.strip_prefix("log:"))
        .unwrap();
    let record = vta_service::webvh_store::get_did(webvh, y).await.unwrap();
    assert_eq!(record.unwrap().context_id, CTX);
    let listed = document_of(&w, y).await.to_string();
    assert!(listed.contains(caller().strip_prefix("did:key:").unwrap()));
    give_entry(&w, y, vec![NEIGHBOURS.into()]).await;

    known_after_a_start(&w, y, false).await;
    callers_key_is_not_a_method_of(&w, y).await;
    let contexts = &w.ctx.contexts_ks;
    let failed = async || {
        log_check::check_stored_logs(webvh, keys, contexts)
            .await
            .unwrap()
            .iter()
            .any(|f| f.did == *y && f.failed())
    };
    assert!(failed().await);

    // The operator puts the log its host has back, with the DID's own context.
    let log = log_of(&w, y).await.unwrap();
    let published = log.lines().next().unwrap();
    let put_back =
        log_check::restore_log(webvh, keys, contexts, y, published, true, Some(NEIGHBOURS)).await;
    assert_eq!(put_back.unwrap(), NEIGHBOURS);
    assert!(!document_of(&w, y).await.to_string().contains("#another"));
    assert!(!failed().await);
    known_after_a_start(&w, y, true).await;
    callers_key_is_not_a_method_of(&w, y).await;
    // And its own administrator can change it again.
    delete_acl_entry(&w.ctx.acl_ks, y).await.unwrap();
    let mut doc = document_of(&w, y).await;
    doc["alsoKnownAs"] = json!(["https://neighbour.example/me"]);
    let (status, body) = as_neighbour(
        &w,
        t::TASK_WEBVH_DIDS_UPDATE_1_1,
        json!({ "did": y, "document": doc }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Whether a start gives the resolver `did`'s stored document.
async fn known_after_a_start(w: &World, did: &str, known: bool) {
    let resolver = w.ctx.state.did_resolver.clone().unwrap();
    resolver.remove(did).await;
    vta_service::test_support::preload_as_at_start(&w.ctx.state).await;
    let hit = resolver.resolve(did).await.is_ok_and(|r| r.cache_hit);
    assert_eq!(hit, known);
}

/// Ordinary administrators do what they did before.
#[tokio::test]
async fn ordinary_administrators_are_not_held_back() {
    let w = world(AdminScope::Context, admin()).await;
    set_contexts(&w, &w.x, vec![CTX.into()]).await;
    let (status, body) = as_caller(
        &w,
        t::TASK_ACL_GRANT_0_3,
        json!({ "entry": {
            "subject": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "role": "reader", "capabilities": { "scope": "ceiling" },
            "act": { "scope": "contexts", "contexts": [CTX] }, "keys": { "scope": "all" },
            "purposes": { "scope": "any" } } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = as_caller(
        &w,
        t::TASK_CONTEXTS_DELETE_1_2,
        json!({ "id": CTX, "force": true, "abandonHostCopies": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    for (what, edit, allowed) in [
        ("plain", (|_: &mut AclEntry| {}) as fn(&mut AclEntry), true),
        (
            "every capability of its role listed",
            |e| e.capabilities = vti_common::acl::derived_capabilities_for_role(&Role::Admin),
            true,
        ),
        (
            "approves nothing",
            |e| e.approve_scope = vti_common::acl::ApproveScope::None,
            true,
        ),
        (
            "with an expiry",
            |e| e.expires_at = Some(vti_common::auth::session::now_epoch() + 31_536_000),
            false,
        ),
    ] {
        let mut me = AclEntry::new(caller(), Role::Admin, "test");
        edit(&mut me);
        let w = world(AdminScope::Unrestricted, me).await;
        let mut template = serde_json::to_value(
            vta_sdk::did_templates::load_embedded("didcomm-mediator").unwrap(),
        )
        .unwrap();
        template["name"] = json!("of-all");
        let (status, body) = as_caller(
            &w,
            t::TASK_DID_TEMPLATES_CREATE_3_1,
            json!({ "template": template }),
        )
        .await;
        assert_eq!(status.is_success(), allowed, "{what}: {body}");
    }
}

/// The operation rows of `action` the caller's requests left, as their resource
/// and detail.
async fn rows_of(w: &World, action: &str) -> Vec<(String, String)> {
    w.ctx
        .state
        .audit_ks
        .prefix_iter_raw("log:")
        .await
        .unwrap()
        .iter()
        .filter_map(|(_, raw)| serde_json::from_slice::<vta_audit::VtaAuditEnvelope>(raw).ok())
        .filter_map(|row| match row.event {
            vta_audit::VtaAuditEvent::VtaOperation(op)
                if op.action == action && row.actor_did_plain == Some(caller()) =>
            {
                assert_eq!(
                    op.context_id, None,
                    "a context's administrator reads its rows"
                );
                Some((
                    row.target_did_plain.or(op.resource).unwrap_or_default(),
                    op.detail.unwrap_or_default(),
                ))
            }
            _ => None,
        })
        .collect()
}

/// `did`'s record put in `context`, as `restore-log --context` does.
async fn move_record(w: &World, did: &str, context: &str) {
    let ks = &w.ctx.state.webvh_ks;
    let mut record = vta_service::webvh_store::get_did(ks, did)
        .await
        .unwrap()
        .unwrap();
    record.context_id = context.into();
    vta_service::webvh_store::store_did(ks, &record)
        .await
        .unwrap();
}

/// A name that is of no DID kept here.
const PLAIN: &str = "did:example:plain#key";

/// The key kept as `from` under another name, `to`, without a label: what an
/// earlier version's rename left.
async fn renamed_by_an_earlier_version(w: &World, from: &str, to: &str) {
    let ks = &w.ctx.state.keys_ks;
    let mut record: vta_sdk::keys::KeyRecord = ks
        .get(vta_service::keys::store_key(from))
        .await
        .unwrap()
        .unwrap();
    record.key_id = to.into();
    record.label = None;
    ks.insert(vta_service::keys::store_key(to), &record)
        .await
        .unwrap();
    ks.remove(vta_service::keys::store_key(from)).await.unwrap();
}

/// A DID keeps every name its log ever stated. Dropping one frees none of its
/// keys and lets none in. The log says whose entry it was, the answer does not.
#[tokio::test]
async fn a_name_a_did_stated_once_stays_its_name() {
    const ALIAS: &str = "did:web:other-name.example";
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    let key = format!("{y}#key-0");
    let mut document = document_of(&w, &y).await;
    document["alsoKnownAs"] = json!([ALIAS]);
    let (status, body) = update_document(&w, &y, &document).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    export(&w, &key).await.unwrap();
    give_entry(&w, ALIAS, vec![]).await;
    export(&w, &key).await.unwrap_err();

    let mut document = document_of(&w, &y).await;
    document["alsoKnownAs"] = json!([]);
    let (status, body) = update_document(&w, &y, &document).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = export(&w, &key).await.unwrap_err();
    says_nothing_of_the_entry(&text);
    assert!(!text.contains(ALIAS), "{text}");
    let (resource, detail) = rows_of(&w, "subject.authority-refused")
        .await
        .pop()
        .unwrap();
    assert_eq!(resource, key);
    assert!(detail.contains(ALIAS) && detail.contains(&y), "{detail}");

    let (document, _) = with_callers_key(&w, &y).await;
    let (status, body) = update_document(&w, &y, &document).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // Nor does the DID's deletion end it, for a key it leaves behind.
    let (status, body) = own_did(&w, CTX, "https://mine.example/", Some(&key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mine = body["payload"]["did"].as_str().unwrap().to_string();
    vta_service::webvh_store::delete_did(&w.ctx.state.webvh_ks, &y)
        .await
        .unwrap();
    export(&w, &format!("{mine}#key-0")).await.unwrap_err();
    // Without the entry, nothing holds it.
    delete_acl_entry(&w.ctx.acl_ks, ALIAS).await.unwrap();
    export(&w, &format!("{mine}#key-0")).await.unwrap();
}

/// A second record of a subject's key is the subject's key, whichever DID and
/// name it was made for.
#[tokio::test]
async fn a_copy_of_a_subjects_key_is_the_subjects_key() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![NEIGHBOURS.into()]).await;
    let key = format!("{y}#key-0");
    let (status, body) = own_did(&w, CTX, "https://mine.example/", Some(&key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let copy = format!("{}#key-0", body["payload"]["did"].as_str().unwrap());
    export(&w, &copy).await.unwrap_err();
    // Nor where the DID's record is of another context than either record.
    move_record(&w, &y, NEIGHBOURS).await;
    export(&w, &copy).await.unwrap_err();
    // A revoked record still says whose the key is.
    let (status, body) = as_caller(&w, t::TASK_KEYS_REVOKE_0_1, json!({ "keyId": key })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    export(&w, &copy).await.unwrap_err();
    set_contexts(&w, &y, vec![CTX.into()]).await;
    export(&w, &copy).await.unwrap();
}

/// A record moved to another context leaves the DID tied to the one it was in:
/// a key its log lists there, under any name, stays the DID's.
#[tokio::test]
async fn a_did_is_tied_to_every_context_its_record_was_in() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![NEIGHBOURS.into()]).await;
    renamed_by_an_earlier_version(&w, &format!("{y}#key-0"), PLAIN).await;
    export(&w, PLAIN).await.unwrap_err();
    move_record(&w, &y, NEIGHBOURS).await;
    export(&w, PLAIN).await.unwrap_err();
    vta_service::webvh_store::delete_did(&w.ctx.state.webvh_ks, &y)
        .await
        .unwrap();
    export(&w, PLAIN).await.unwrap_err();
    delete_acl_entry(&w.ctx.acl_ks, &y).await.unwrap();
    export(&w, PLAIN).await.unwrap();
}

/// A key the document no longer lists was the DID's all the same.
#[tokio::test]
async fn a_key_a_log_listed_once_is_the_dids_key() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![CTX.into()]).await;
    let mut document = document_of(&w, &y).await;
    document["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .remove(1);
    document["keyAgreement"] = json!([]);
    let (status, body) = update_document(&w, &y, &document).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    renamed_by_an_earlier_version(&w, &format!("{y}#key-1"), PLAIN).await;
    export(&w, PLAIN).await.unwrap();
    set_contexts(&w, &y, vec![NEIGHBOURS.into()]).await;
    export(&w, PLAIN).await.unwrap_err();
}

/// What only takes a wider subject's rights away is its context's
/// administrator's, and leaves a row that says whose they were. The entry, and
/// an approver, are not.
#[tokio::test]
async fn a_wider_subjects_keys_are_ended_with_an_audit_row() {
    let w = world(AdminScope::Context, admin()).await;
    let y = webvh_subject(&w, vec![]).await;
    let key = format!("{y}#key-0");
    let mut document = document_of(&w, &y).await;
    document["authentication"] = json!([]);
    let (status, body) = update_document(&w, &y, &document).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = as_caller(&w, t::TASK_KEYS_REVOKE_0_1, json!({ "keyId": key })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.to_string().contains("entry"), "{body}");
    let rows = rows_of(&w, "subject.keys-ended").await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    for (resource, detail) in &rows {
        assert!([&y, &key].contains(&resource), "{resource}");
        assert!(detail.contains(&format!("entry of {y}")), "{detail}");
    }
    let (status, body) = delete(&w, &y).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // One the caller could write leaves no such row.
    let (status, body) = own_did(&w, CTX, "https://approver.example/", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let z = body["payload"]["did"].as_str().unwrap().to_string();
    let mut document = document_of(&w, &z).await;
    document["authentication"] = json!([]);
    let (status, body) = update_document(&w, &z, &document).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(rows_of(&w, "subject.keys-ended").await.len(), 2);
    name_approver(&w, &z).await;
    let (status, body) = delete(&w, &z).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

async fn key_records_of(w: &World, did: &str) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    for (_, raw) in w.ctx.keys_ks.prefix_iter_raw("key:").await.unwrap() {
        let key: vta_sdk::keys::KeyRecord = serde_json::from_slice(&raw).unwrap();
        if key.key_id.starts_with(&format!("{did}#")) {
            found.push((key.key_id, key.context_id));
        }
    }
    found.sort();
    found
}

/// A key named for a DID stays in the context that keeps it, whoever has the
/// DID's record: one an earlier version moved, or an import of its public log.
#[tokio::test]
async fn a_did_is_deleted_without_the_keys_of_another_context() {
    use vta_service::webvh_store as store;
    for imported in [false, true] {
        let w = world(AdminScope::Context, admin()).await;
        let ks = &w.ctx.state.webvh_ks;
        let did = neighbours_did(&w).await;
        let kept = key_records_of(&w, &did).await;
        assert!(!kept.is_empty() && kept.iter().all(|(_, c)| c.as_deref() != Some(CTX)));
        let log = log_of(&w, &did).await.unwrap();
        let mut record = store::get_did(ks, &did).await.unwrap().unwrap();
        // No context acts as it, as after an import with `setPrimary: false`.
        let mut home = vta_service::contexts::get_context(&w.ctx.contexts_ks, &record.context_id)
            .await
            .unwrap()
            .unwrap();
        home.did = None;
        vta_service::contexts::store_context(&w.ctx.contexts_ks, &home)
            .await
            .unwrap();
        delete_acl_entry(&w.ctx.acl_ks, &did).await.unwrap();
        if imported {
            store::delete_did(ks, &did).await.unwrap();
            let scid = vta_sdk::did_scid::scid_forms(&did).unwrap().0;
            store::delete_scid_identity(ks, &scid).await.unwrap();
        }
        record.context_id = CTX.into();
        record.next_fragment_id = if imported { 1 } else { record.next_fragment_id };
        store::store_did(ks, &record).await.unwrap();
        store::store_did_log(ks, &did, &log).await.unwrap();

        let (status, body) = delete(&w, &did).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert!(body.to_string().contains("check-logs"), "{body}");
        assert!(!body.to_string().contains(&home.id), "{body}");
        assert_eq!(key_records_of(&w, &did).await, kept);
        assert!(log_of(&w, &did).await.is_some());
        // Nor with its context.
        let (status, body) = as_caller(
            &w,
            t::TASK_CONTEXTS_DELETE_1_2,
            json!({ "id": CTX, "force": true, "abandonHostCopies": true }),
        )
        .await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert!(body.to_string().contains("check-logs"), "{body}");
        assert_eq!(key_records_of(&w, &did).await, kept);

        // Who administers both ends the DID, and the keys still stay.
        let operator = super_admin_claims();
        let token = w.ctx.mint_token(&operator.did, "admin", vec![]).await;
        let mut doc = serde_json::from_value(unsigned(
            &w,
            t::TASK_WEBVH_DIDS_DELETE_1_0,
            &operator.did,
            json!({ "did": did }),
        ))
        .unwrap();
        vta_service::test_support::sign_as_test_admin(&mut doc);
        let (status, body) = post(&w, Some(&token), &serde_json::to_value(&doc).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(log_of(&w, &did).await.is_none());
        assert_eq!(key_records_of(&w, &did).await, kept);
    }
}

/// A stored log that does not verify is not given out, and no document is read
/// from it.
#[tokio::test]
async fn a_stored_log_that_does_not_verify_is_not_served() {
    use tower::ServiceExt;
    use vta_service::webvh_store as store;
    let w = world(AdminScope::Context, admin()).await;
    let did = webvh_subject(&w, vec![CTX.into()]).await;
    let ks = &w.ctx.state.webvh_ks;
    let get = async || {
        let request = axum::http::Request::builder()
            .uri(format!("/did/{did}/log"))
            .header("x-forwarded-for", "203.0.113.9")
            .body(axum::body::Body::empty())
            .unwrap();
        w.router.clone().oneshot(request).await.unwrap().status()
    };
    let document = async || {
        vta_service::operations::persona::own_document(
            vta_service::operations::persona::PersonaStores::from_state(&w.ctx.state),
            &did,
        )
        .await
        .unwrap()
    };
    let log = log_of(&w, &did).await.unwrap();
    for _ in 0..2 {
        assert_eq!(get().await, StatusCode::OK);
        assert!(document().await.is_some());
    }
    let forged = unverifiable_log(&log, &did, &did).await;
    store::store_did_log(ks, &did, &forged).await.unwrap();
    assert_eq!(get().await, StatusCode::NOT_FOUND);
    assert_eq!(document().await, None);
    store::store_did_log(ks, &did, &log).await.unwrap();
    assert_eq!(get().await, StatusCode::OK);
}

/// A deleted DID's imported and internal keys take their stored secrets along;
/// a key named for it in another context keeps its own.
#[tokio::test]
async fn a_deleted_did_takes_the_stored_secrets_of_its_keys() {
    use vta_service::test_support::{seed_stored_keys, stored_secrets};
    let (did, log) = a_log_from_elsewhere().await;
    let w = world(AdminScope::Context, admin()).await;
    let (status, body) = import_log(&w, &log).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let state = &w.ctx.state;
    let named = |name: &str| format!("{did}#{name}");
    seed_stored_keys(
        state,
        CTX,
        &named("pre-rotation-30"),
        &named("pre-rotation-31"),
    )
    .await;
    let theirs = (named("pre-rotation-28"), named("pre-rotation-29"));
    seed_stored_keys(state, NEIGHBOURS, &theirs.0, &theirs.1).await;
    assert_eq!(stored_secrets(state).await.len(), 4);
    // An operator: the caller administers one of the two contexts.
    let resolver = state.did_resolver.as_ref().unwrap();
    let deps = vta_service::operations::did_webvh::WebvhDeps::from_app_state(state, resolver);
    let operator = super_admin_claims();
    // One that is not told where internal keys are stored leaves none behind: it
    // changes nothing.
    use vta_service::operations::did_webvh::{
        DeleteDidOptions, delete_did_webvh, delete_did_webvh_with,
    };
    let no = delete_did_webvh(&deps, &operator, &did, None, "test").await;
    assert!(no.unwrap_err().to_string().contains("internal key"));
    assert_eq!(stored_secrets(state).await.len(), 4);
    let told = DeleteDidOptions::default().with_internal_keys(&state.internal_ks);
    delete_did_webvh_with(&deps, &operator, &did, None, "test", told)
        .await
        .unwrap();
    assert_eq!(
        stored_secrets(state).await,
        [
            format!("internal:{}", theirs.0),
            format!("secret:{}", theirs.1)
        ]
    );
}
