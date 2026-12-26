//! `vault/sign-trust-task` signs for the purpose the document's type demands.
//!
//! VTI-KEY-022 and VTI-KEY-106: an operational Trust Task document is signed
//! for `authentication`; `assertionMethod` is only for the approver/attestation
//! types the registry names. The vault used to sign everything for
//! `assertionMethod`, so a relying party that (rightly) refuses
//! `assertionMethod` on operational tasks refused every document a wallet
//! session had the VTA sign for it.
//!
//! These tests sign through `/trust-tasks` with a real key held in the
//! entry's context, then check the proof: its declared purpose, and that it
//! verifies over the envelope under the principal's public key (so the purpose
//! is inside the signature, not pasted on afterwards). The refusal paths cover
//! a `type` that is not a Type URI and an envelope that already carries a
//! proof, whatever purpose that proof names.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use vta_service::test_support::{build_test_app, did_for_seed, sign_as};
use vti_common::vault::{
    SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultSecret, VaultStatus,
    put_stored_vault_entry,
};

const CALLER_SEED: u8 = 0x61;
const CONTEXT: &str = "wallet";
const ENTRY: &str = "persona-1";
const VTA: &str = "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD";
const SIGN_TT: &str = "https://trusttasks.org/spec/vault/sign-trust-task/0.2";
const KEYS_CREATE: &str = "https://trusttasks.org/spec/keys/create/0.1";

fn now() -> String {
    vta_sdk::tt_time::now_rfc3339_secs()
}

fn signed_doc(type_uri: &str, payload: Value) -> Value {
    signed_doc_by(CALLER_SEED, type_uri, payload)
}

fn signed_doc_by(seed: u8, type_uri: &str, payload: Value) -> Value {
    let mut typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuedAt": now(),
        "issuer": did_for_seed(seed).0,
        "recipient": VTA,
        "payload": payload,
    }))
    .expect("envelope deserialises");
    sign_as(seed, &mut typed);
    serde_json::to_value(&typed).expect("envelope serialises")
}

async fn post(router: &axum::Router, token: &str, doc: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/trust-tasks")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(doc).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A signing-capable app: the entry's context, a key minted in it, and a
/// `did-self-issued` entry whose principal is that key's `did:key`.
/// Returns the router, a token, the principal DID and its raw public key.
async fn app() -> (axum::Router, String, String, Vec<u8>) {
    let (router, token, principal, public_key, _) = app_with_ctx().await;
    (router, token, principal, public_key)
}

/// [`app`], with the test context, to mint other callers' tokens.
async fn app_with_ctx() -> (
    axum::Router,
    String,
    String,
    Vec<u8>,
    vta_service::test_support::TestAppContext,
) {
    let (router, ctx) = build_test_app().await;
    vta_service::contexts::create_context(&ctx.contexts_ks, CONTEXT, "Wallet personas")
        .await
        .expect("context");
    let token = ctx
        .mint_token(&did_for_seed(CALLER_SEED).0, "admin", vec![])
        .await;

    let (status, body) = post(
        &router,
        &token,
        &signed_doc(
            KEYS_CREATE,
            json!({ "keyType": "ed25519", "derivationPath": "", "label": "persona", "contextId": CONTEXT }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "keys/create: {body}");
    let key = &body["payload"]["key"];
    // The entry keeps the key as stored, as `vault/upsert` writes it: the
    // name `keys/create` answered with resolves in the creator's namespace
    // (VTI-B084).
    let name = key["keyId"].as_str().expect("keyId");
    let handle = vta_keys::owner::handle_of(&ctx.keys_ks, &did_for_seed(CALLER_SEED).0, None)
        .await
        .expect("creator's handle");
    let key_id = vta_keys::owner::resolve(&ctx.keys_ks, handle.as_deref(), name)
        .await
        .expect("creator's key");
    let public_key = key["publicKey"].as_str().expect("publicKey").to_string();
    let principal = format!("did:key:{public_key}");
    let (_, multicodec) = multibase::decode(&public_key).expect("multibase public key");
    assert_eq!(&multicodec[..2], &[0xed, 0x01], "an Ed25519 multikey");

    let stamp = "2026-01-01T00:00:00Z".to_string();
    let entry = StoredVaultEntry {
        entry: VaultEntry {
            id: ENTRY.to_string(),
            context_id: CONTEXT.to_string(),
            targets: vec![SiteTarget::WebOrigin {
                origin: "https://rp.example".to_string(),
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
            signing_key_id: key_id,
            secure_notes: None,
        },
    };
    put_stored_vault_entry(&ctx.vault_ks, &entry)
        .await
        .expect("seed the signing entry");
    (router, token, principal, multicodec[2..].to_vec(), ctx)
}

fn unsigned(type_uri: &str, principal: &str) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": principal,
        "recipient": "did:web:rp.example",
        "issuedAt": now(),
        "payload": {},
    })
}

async fn sign(router: &axum::Router, token: &str, envelope: Value) -> (StatusCode, Value) {
    post(
        router,
        token,
        &signed_doc(
            SIGN_TT,
            json!({ "entryId": ENTRY, "unsignedEnvelope": envelope }),
        ),
    )
    .await
}

/// Sign `type_uri`, assert the proof names `purpose`, and verify it over the
/// envelope under the principal's key.
async fn assert_signed_for(type_uri: &str, purpose: &str) {
    assert_signed_with(type_uri, json!({}), purpose).await;
}

/// [`assert_signed_for`], with `payload` in the envelope.
async fn assert_signed_with(type_uri: &str, payload: Value, purpose: &str) {
    let (router, token, principal, public_key) = app().await;
    let mut envelope = unsigned(type_uri, &principal);
    envelope["payload"] = payload;
    let (status, body) = sign(&router, &token, envelope.clone()).await;
    assert_eq!(status, StatusCode::OK, "{type_uri}: {body}");

    let signed = body["payload"]["signedEnvelope"].clone();
    assert_eq!(
        signed["proof"]["proofPurpose"], purpose,
        "{type_uri}: {signed}"
    );
    let mut stripped = signed.clone();
    let proof_value = stripped
        .as_object_mut()
        .expect("object")
        .remove("proof")
        .expect("a proof");
    assert_eq!(stripped, envelope, "every other member is unchanged");

    let proof: affinidi_data_integrity::DataIntegrityProof =
        serde_json::from_value(proof_value).expect("a Data Integrity proof");
    proof
        .verify_with_public_key(
            &stripped,
            &public_key,
            affinidi_data_integrity::VerifyOptions::new(),
        )
        .expect("the proof verifies over the envelope");

    // The declared purpose is covered by the signature: relabelling it breaks
    // verification, so no intermediary can turn one into the other.
    let mut relabelled = proof.clone();
    relabelled.proof_purpose = if purpose == "authentication" {
        "assertionMethod".into()
    } else {
        "authentication".into()
    };
    assert!(
        relabelled
            .verify_with_public_key(
                &stripped,
                &public_key,
                affinidi_data_integrity::VerifyOptions::new()
            )
            .is_err(),
        "a relabelled purpose must not verify"
    );
}

#[tokio::test]
async fn operational_documents_are_signed_for_authentication() {
    for type_uri in [
        "https://trusttasks.org/spec/acl/grant/0.1",
        "https://trusttasks.org/spec/did-management/did/list/0.2",
        "https://trusttasks.org/spec/auth/step-up/approve-request/0.5",
    ] {
        assert_signed_for(type_uri, "authentication").await;
    }
}

/// The `assertionMethod` approval versions are still signed for
/// `assertionMethod` — when they decline, which `vault/sign-trust-task/0.2`
/// signs without user verification. An approval that does not decline needs
/// item 7a (VTI-KEY-089), which 0.2 cannot carry: see
/// `approvals_that_do_not_decline_need_user_verification`.
#[tokio::test]
async fn approver_decisions_are_signed_for_assertion_method() {
    for (type_uri, declining) in [
        (
            "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
            "denied",
        ),
        (
            "https://trusttasks.org/spec/task-consent/decision/0.2",
            "deny",
        ),
    ] {
        assert_signed_with(
            type_uri,
            json!({ "decision": declining }),
            "assertionMethod",
        )
        .await;
    }
}

/// VTI-KEY-089 in every version: an approval that does not decline, in its
/// `assertionMethod` versions too, is not signed by a door that cannot carry
/// user verification; and a gated slug outside the registry's own request
/// type, or a type the member signs only on their own device, is refused.
#[tokio::test]
async fn approvals_that_do_not_decline_need_user_verification() {
    let (router, token, principal, _) = app().await;
    for (type_uri, payload) in [
        (
            "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
            json!({ "decision": "approved" }),
        ),
        (
            "https://trusttasks.org/spec/task-consent/decision/0.2",
            json!({ "decision": "approve" }),
        ),
        (
            "https://trusttasks.org/spec/task-consent/decision/0.2",
            json!({}),
        ),
        (
            "https://trusttasks.org/spec/task-consent/decision/0.2#response",
            json!({}),
        ),
        (
            "https://registry.example/spec/auth/step-up/approve-response/0.7",
            json!({}),
        ),
        (
            "https://trusttasks.org/spec/confirm/response/0.1",
            json!({}),
        ),
        (
            "https://trusttasks.org/spec/auth/step-up/approver/attest/0.2",
            json!({}),
        ),
        (
            "https://trusttasks.org/spec/consent/decision/1.0",
            json!({}),
        ),
        // A registry type this build does not classify, built rather than
        // spelled so the produced-URI census does not read it as sent.
        (
            format!("{}/spec/approvals/new-kind/0.1", "https://trusttasks.org").leak(),
            json!({}),
        ),
    ] {
        let mut envelope = unsigned(type_uri, &principal);
        envelope["payload"] = payload;
        let (status, body) = sign(&router, &token, envelope).await;
        assert_ne!(status, StatusCode::OK, "{type_uri}: {body}");
        assert!(
            !body.to_string().contains("signedEnvelope"),
            "{type_uri} was signed: {body}"
        );
    }
}

/// The purpose is decided by the type, so a type that is not a Type URI
/// cannot be signed for any purpose. A string that is not one is refused by the
/// handler as `envelopeInvalid`; a non-string never gets that far, because the
/// published schema types `type` as a string and the gate refuses it as
/// `malformedRequest`.
#[tokio::test]
async fn a_type_that_is_not_a_type_uri_is_refused() {
    let (router, token, principal, _) = app().await;
    for bad in [
        json!("approve-response"),
        json!("http://trusttasks.org/spec/acl/grant/0.1"),
        json!("https://trusttasks.org/spec/acl/grant/latest"),
        json!(42),
    ] {
        let mut envelope = unsigned("https://trusttasks.org/spec/acl/grant/0.1", &principal);
        envelope["type"] = bad.clone();
        let (status, body) = sign(&router, &token, envelope).await;
        assert_ne!(status, StatusCode::OK, "{bad}: {body}");
        let text = body.to_string();
        let expected = if bad.is_string() {
            "envelopeInvalid"
        } else {
            "malformedRequest"
        };
        assert!(
            text.contains(expected) && !text.contains("signedEnvelope"),
            "{bad} must be refused as {expected}: {text}"
        );
    }
}

/// A requester cannot pick the purpose by pre-filling a proof: an envelope
/// that carries one is refused, whatever purpose it names. The published
/// schema forbids `proof` on `unsignedEnvelope`, so the gate refuses it before
/// the handler's own `envelopeAlreadyProofed` check.
#[tokio::test]
async fn a_requester_supplied_proof_is_refused() {
    let (router, token, principal, _) = app().await;
    let mut envelope = unsigned("https://trusttasks.org/spec/acl/grant/0.1", &principal);
    envelope["proof"] = json!({ "type": "DataIntegrityProof", "proofPurpose": "assertionMethod" });
    let (status, body) = sign(&router, &token, envelope).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    let text = body.to_string();
    assert!(
        text.contains("malformedRequest") && !text.contains("signedEnvelope"),
        "refused before signing: {text}"
    );
}

/// VTI-KEY-089 at the vault: an application
/// entry and a context admin of the entry's context — each of which holds
/// `sign-trust-task` there — ask the vault to sign, as the approver, a
/// `task-consent/decision/0.2` or `auth/step-up/approve-response/0.7` that
/// approves. Neither is signed on `vault/sign-trust-task/0.2` (no user
/// verification) nor on 0.4 without item 7a; and neither can supply item 7a,
/// which only the principal's enrolled device's user-verification key gives.
#[tokio::test]
async fn vti_key_089_an_application_entry_or_context_admin_cannot_have_the_vault_sign_an_approval()
{
    let (router, _, principal, _, ctx) = app_with_ctx().await;
    for (seed, role) in [(0x62u8, "application"), (0x63u8, "admin")] {
        let caller = did_for_seed(seed).0;
        let token = ctx.mint_token(&caller, role, vec![CONTEXT.into()]).await;
        for (type_uri, payload) in [
            (
                "https://trusttasks.org/spec/task-consent/decision/0.2",
                json!({ "challenge": "c1", "payloadDigest": "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR", "decision": "approve" }),
            ),
            (
                "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
                json!({ "subject": principal, "challenge": "c1", "decision": "approved" }),
            ),
        ] {
            let mut envelope = unsigned(type_uri, &principal);
            envelope["payload"] = payload;
            for sign_tt in [
                SIGN_TT,
                "https://trusttasks.org/spec/vault/sign-trust-task/0.4",
            ] {
                let (status, body) = post(
                    &router,
                    &token,
                    &signed_doc_by(
                        seed,
                        sign_tt,
                        json!({ "entryId": ENTRY, "unsignedEnvelope": envelope }),
                    ),
                )
                .await;
                let text = body.to_string();
                assert!(
                    status != StatusCode::OK || !text.contains("signedEnvelope"),
                    "{role} had {type_uri} signed through {sign_tt}: {text}"
                );
                assert!(!text.contains("signedEnvelope"), "{role}: {text}");
            }
            // Control: the same caller has an operational document signed, so
            // the refusal is the approval's, not a lack of access.
            let (status, body) = post(
                &router,
                &token,
                &signed_doc_by(
                    seed,
                    SIGN_TT,
                    json!({
                        "entryId": ENTRY,
                        "unsignedEnvelope": unsigned(
                            "https://trusttasks.org/spec/acl/grant/0.1",
                            &principal,
                        ),
                    }),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{role} control: {body}");
        }
    }
}

/// A case variant of the registry's authority on a wallet sign-in type is
/// refused by the vault: the sign-in gate matches the registry's spelling
/// exactly and would pass a variant through ungated, so the vault does not
/// sign it at all.
#[tokio::test]
async fn a_case_variant_of_a_sign_in_type_is_refused() {
    let (router, token, principal, _) = app().await;
    for t in [
        "HTTPS://TRUSTTASKS.ORG/spec/auth/oob/grant/0.5",
        "HTTPS://TRUSTTASKS.ORG/spec/auth/oob/identify/0.2",
        "HTTPS://TRUSTTASKS.ORG/spec/auth/signing-key/authorize/0.1",
    ] {
        assert_refused_by_classification(&router, &token, &principal, t, "registry request").await;
    }
    // The member's own-device types are refused in every spelling.
    for t in [
        "HTTPS://TRUSTTASKS.ORG/spec/auth/step-up/approver/attest/0.2",
        "HTTPS://TRUSTTASKS.ORG/spec/consent/decision/1.0",
    ] {
        assert_refused_by_classification(&router, &token, &principal, t, "own device").await;
    }
}

/// `t` is refused `permissionDenied` by the signing classification, for
/// `reason`, and nothing signed comes back.
async fn assert_refused_by_classification(
    router: &axum::Router,
    token: &str,
    principal: &str,
    t: &str,
    reason: &str,
) {
    let (status, body) = sign(router, token, unsigned(t, principal)).await;
    let text = body.to_string();
    assert_eq!(status, StatusCode::FORBIDDEN, "{t}: {text}");
    assert_eq!(body["payload"]["code"], "permissionDenied", "{t}: {text}");
    assert!(!text.contains("signedEnvelope"), "{t} was signed: {text}");
    let message = body["payload"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("not signed") && message.contains(reason),
        "{t} refused for another reason: {text}"
    );
}
