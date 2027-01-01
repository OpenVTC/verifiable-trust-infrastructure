//! VTI-VTA-006 for `vault/sign-trust-task`: the persona's signature leaves
//! only once its audit row is written, and is recorded exactly once.
//!
//! Driven through `dispatch_trust_task_core`, the spine, because the spine is
//! where the vault family's other rows are written and where this task's
//! success row is skipped.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Value, json};
use trust_tasks_rs::{TrustTask, TypeUri};
use vta_sdk::protocols::audit_management::list::AuditLogEntry;
use vti_common::error::AppError;
use vti_common::vault::{
    SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultSecret, VaultStatus,
    put_stored_vault_entry,
};

use super::vault::SIGN_TRUST_TASK_ACTION;
use crate::server::AppState;
use crate::test_support::{build_signing_test_app_state_with_sink, super_admin_claims};

const CONTEXT: &str = "wallet";
pub(super) const ENTRY: &str = "persona-1";
const SIGN_TT: &str = "https://trusttasks.org/spec/vault/sign-trust-task/0.2";
const KEYS_CREATE: &str = "https://trusttasks.org/spec/keys/create/0.1";

/// Keeps every row, and refuses the signing row while `refuse` is set: the
/// store that would not take one more write.
#[derive(Default)]
struct Sink {
    rows: Mutex<Vec<AuditLogEntry>>,
    refuse: Mutex<bool>,
}

#[async_trait]
impl vta_audit::AuditSink for Sink {
    async fn record(&self, entry: &AuditLogEntry) -> Result<(), AppError> {
        if entry.action == SIGN_TRUST_TASK_ACTION && *self.refuse.lock().unwrap() {
            return Err(AppError::Internal("journal poisoned".into()));
        }
        self.rows.lock().unwrap().push(entry.clone());
        Ok(())
    }
}

impl Sink {
    fn signing_rows(&self) -> usize {
        self.rows
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.action == SIGN_TRUST_TASK_ACTION)
            .count()
    }
}

async fn dispatch(state: &AppState, uri: &str, payload: Value) -> (bool, Value) {
    let type_uri: TypeUri = uri.parse().expect("type URI");
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri,
        payload,
    );
    doc.issuer = Some(super_admin_claims().did);
    doc.recipient = state.config.read().await.vta_did.clone();
    doc.issued_at = Some(vta_sdk::tt_time::stamp(crate::clock::now()));
    crate::test_support::sign_as_test_admin(&mut doc);
    let body = serde_json::to_vec(&doc).expect("serialize");
    let outcome = super::dispatch_trust_task_core(
        state,
        &super_admin_claims(),
        &body,
        super::transport::TransportConfidentiality::EndToEnd,
    )
    .await;
    let value = serde_json::from_slice(&outcome.body).unwrap_or(Value::Null);
    (outcome.status.is_success(), value)
}

/// A persona entry whose principal is a `did:key` minted in [`CONTEXT`].
pub(super) async fn seed_entry(state: &AppState) -> String {
    crate::contexts::create_context(&state.contexts_ks, CONTEXT, "Wallet personas")
        .await
        .expect("context");
    let (ok, body) = dispatch(
        state,
        KEYS_CREATE,
        json!({ "keyType": "ed25519", "derivationPath": "", "label": "persona", "contextId": CONTEXT }),
    )
    .await;
    assert!(ok, "keys/create: {body}");
    let key = &body["payload"]["key"];
    // The entry keeps the key as stored, as `vault/upsert` writes it: the
    // name `keys/create` answered with resolves in the creator's namespace
    // (VTI-B084).
    let name = key["keyId"].as_str().expect("keyId");
    let handle = vta_keys::owner::handle_of(&state.keys_ks, &super_admin_claims().did, None)
        .await
        .unwrap();
    let key_id = vta_keys::owner::resolve(&state.keys_ks, handle.as_deref(), name)
        .await
        .unwrap();
    let principal = format!("did:key:{}", key["publicKey"].as_str().expect("publicKey"));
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
    put_stored_vault_entry(&state.vault_ks, &entry)
        .await
        .expect("seed the signing entry");
    principal
}

fn sign_request(principal: &str) -> Value {
    json!({
        "entryId": ENTRY,
        "unsignedEnvelope": {
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/auth/authenticate/0.3",
            "issuer": principal,
            "recipient": "did:web:rp.example",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_offset(),
            "payload": {},
        },
    })
}

#[tokio::test]
async fn vti_vta_006_a_vault_signature_that_cannot_be_recorded_is_withheld() {
    let sink = Arc::new(Sink::default());
    let (state, _dir) =
        build_signing_test_app_state_with_sink(Some(sink.clone() as vta_audit::SharedAuditSink))
            .await;
    let principal = seed_entry(&state).await;

    *sink.refuse.lock().unwrap() = true;
    let (ok, body) = dispatch(&state, SIGN_TT, sign_request(&principal)).await;
    assert!(!ok, "an unrecorded signature must not leave: {body}");
    // The refusal is the VTA's own signed reply; it carries no signed envelope.
    assert!(
        body["payload"]["signedEnvelope"].is_null(),
        "no signed envelope in a refusal: {body}"
    );
    assert_eq!(body["payload"]["retryable"], true, "{body}");

    // Once the sink records, the same request signs, and the trail holds one
    // row for it: the handler's, not the handler's and the spine's.
    *sink.refuse.lock().unwrap() = false;
    let (ok, body) = dispatch(&state, SIGN_TT, sign_request(&principal)).await;
    assert!(ok, "signs once the row is written: {body}");
    assert!(
        body["payload"]["signedEnvelope"]["proof"].is_object(),
        "{body}"
    );
    assert_eq!(sink.signing_rows(), 1, "exactly one row per signature");
    let rows = sink.rows.lock().unwrap();
    let row = rows
        .iter()
        .find(|r| r.action == SIGN_TRUST_TASK_ACTION)
        .expect("the signing row");
    assert_eq!(row.resource.as_deref(), Some(ENTRY));
    assert_eq!(row.context_id.as_deref(), Some(CONTEXT));
    let detail = row.detail.as_deref().unwrap_or_default();
    assert!(
        detail.contains("type=https://trusttasks.org/spec/auth/authenticate/0.3"),
        "{detail}"
    );
}

// ── VTI-KEY-089: approvals on the 0.1 / 0.2 path ────────────────────────

const APPROVE_RESPONSE_0_7: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";
const APPROVE_RESPONSE_0_8: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.8";
const DECISION_0_2: &str = "https://trusttasks.org/spec/task-consent/decision/0.2";
const DECISION_0_3: &str = "https://trusttasks.org/spec/task-consent/decision/0.3";

/// A request to sign an envelope of `type_uri` as `principal`.
fn sign_request_of(principal: &str, type_uri: &str) -> Value {
    let mut request = sign_request(principal);
    request["unsignedEnvelope"]["type"] = json!(type_uri);
    request
}

/// A level-1 principal signs the `assertionMethod` approval versions (0.7,
/// 0.2) only when they decline: one that approves needs item 7a user
/// verification in every version (VTI-KEY-089), which this version of
/// `vault/sign-trust-task` cannot carry. It is refused the level-2 versions
/// (0.8, 0.3) and any approval version neither list names.
#[tokio::test]
async fn vti_key_089_a_level_1_principal_signs_only_the_assertion_method_approval_versions() {
    let (state, _dir) = build_signing_test_app_state_with_sink(None).await;
    let principal = seed_entry(&state).await;

    for (type_uri, declining) in [(APPROVE_RESPONSE_0_7, "denied"), (DECISION_0_2, "deny")] {
        let mut request = sign_request_of(&principal, type_uri);
        request["unsignedEnvelope"]["payload"] = json!({ "decision": declining });
        let (ok, body) = dispatch(&state, SIGN_TT, request).await;
        assert!(ok, "{type_uri}: {body}");
        assert_eq!(
            body["payload"]["signedEnvelope"]["proof"]["proofPurpose"], "assertionMethod",
            "{type_uri}: {body}"
        );
    }
    // A version no list names, built rather than spelled so the produced-URI
    // census does not read it as a document this service sends.
    let unknown = APPROVE_RESPONSE_0_8.replace("/0.8", "/0.9");
    for type_uri in [
        APPROVE_RESPONSE_0_7,
        DECISION_0_2,
        APPROVE_RESPONSE_0_8,
        DECISION_0_3,
        unknown.as_str(),
    ] {
        let (ok, body) = dispatch(&state, SIGN_TT, sign_request_of(&principal, type_uri)).await;
        assert!(!ok, "{type_uri} must not be signed: {body}");
        assert!(
            body["payload"]["signedEnvelope"].is_null(),
            "{type_uri}: {body}"
        );
        assert!(
            body.to_string().contains("not signed"),
            "{type_uri}: {body}"
        );
    }
}

/// A key-role principal (key level 2 or 3) is refused every approval
/// version on this path: the level-2 versions need a user-verification
/// decision bound to the document (VTI-KEY-089), and the older ones would be
/// signed with its attestation key (VTI-KEY-081).
#[cfg(feature = "webs")]
#[tokio::test]
async fn vti_key_089_a_key_role_principal_is_refused_every_approval_on_this_path() {
    use affinidi_did_webs::key_roles::VerificationKey;
    let (state, _dir) = build_signing_test_app_state_with_sink(None).await;
    seed_entry(&state).await;
    let (did, mut record) = crate::self_keys::tests::key_role_webs_record();
    record.attestation_key_id = Some(format!(
        "{did}#{}",
        VerificationKey::Ed25519([3u8; 32]).to_cesr().unwrap()
    ));
    record.operational_key_id = Some(format!(
        "{did}#{}",
        VerificationKey::Ed25519([4u8; 32]).to_cesr().unwrap()
    ));
    record.context_id = CONTEXT.into();
    crate::webs_store::put(&state.webs_ks, &record)
        .await
        .unwrap();
    let mut stored = vti_common::vault::get_stored_vault_entry(&state.vault_ks, ENTRY)
        .await
        .unwrap()
        .expect("the seeded entry");
    stored.entry.principal_did = Some(did.clone());
    if let VaultSecret::DidSelfIssued { did: d, .. } = &mut stored.secret {
        *d = did.clone();
    }
    put_stored_vault_entry(&state.vault_ks, &stored)
        .await
        .unwrap();

    for type_uri in [
        APPROVE_RESPONSE_0_7,
        APPROVE_RESPONSE_0_8,
        DECISION_0_2,
        DECISION_0_3,
    ] {
        let (ok, body) = dispatch(&state, SIGN_TT, sign_request_of(&did, type_uri)).await;
        assert!(!ok, "{type_uri} must not be signed: {body}");
        assert!(
            body["payload"]["signedEnvelope"].is_null(),
            "{type_uri}: {body}"
        );
        if type_uri == APPROVE_RESPONSE_0_8 || type_uri == DECISION_0_3 {
            assert!(
                body.to_string().contains("VTI-KEY-089"),
                "{type_uri}: {body}"
            );
        }
    }
}
