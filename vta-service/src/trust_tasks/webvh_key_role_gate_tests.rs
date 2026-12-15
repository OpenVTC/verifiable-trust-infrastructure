//! The level-1 line (vta/dids/_shared/0.1 CONVENTIONS §3.1): the level-1
//! webvh tasks answer `unsupportedVersion` for a key-role identity, and only
//! to a caller who could change it.

use serde_json::{Value, json};
use trust_tasks_rs::{TrustTask, TypeUri};
use vta_key_roles::{Assurance, RoleKey, render};
use vta_sdk::specs::vta::dids::create::v1_4::{IdentityKeyRole, KeyType};
use vta_sdk::trust_tasks as uris;

use super::*;
use crate::test_support::{admin_claims_for_context, build_signing_test_app_state};

const CTX: &str = "acme";
const OTHER: &str = "other";

fn level_one(did: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{ "id": format!("{did}#key-0"), "type": "Multikey",
            "controller": did, "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" }],
        "authentication": [format!("{did}#key-0")],
        "assertionMethod": [format!("{did}#key-0")],
    })
}

fn level_two(did: &str) -> Value {
    let keys = [
        (IdentityKeyRole::Attestation, KeyType::Ed25519, 1u8),
        (IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        (IdentityKeyRole::Messaging, KeyType::X25519, 3),
    ]
    .map(|(role, key_type, fill)| RoleKey {
        role,
        key_type,
        public_key: vec![fill; 32],
    });
    render(&level_one(did), &keys, &[], &Assurance::RoleSeparated).expect("renders")
}

/// A webvh DID in `CTX` whose log's last entry is `document(did)`.
async fn seed(state: &AppState, scid: &str, document: fn(&str) -> Value) -> String {
    let did = format!("did:webvh:{scid}:host.example:{CTX}");
    let now = chrono::Utc::now();
    let record = vta_sdk::webvh::WebvhDidRecord {
        did: did.clone(),
        server_id: "serverless".into(),
        mnemonic: CTX.into(),
        scid: scid.into(),
        context_id: CTX.into(),
        portable: false,
        log_entry_count: 1,
        pre_rotation_count: 0,
        next_fragment_id: 1,
        created_at: std::time::SystemTime::from(now),
        updated_at: std::time::SystemTime::from(now),
    };
    vta_webvh::webvh_store::store_did(&state.webvh_ks, &record)
        .await
        .unwrap();
    let entry = json!({ "versionId": "1-Qm", "versionTime": "2026-12-01T00:00:00Z",
        "parameters": {}, "state": document(&did) });
    vta_webvh::webvh_store::store_did_log(&state.webvh_ks, &did, &format!("{entry}\n"))
        .await
        .unwrap();
    did
}

async fn run(state: &AppState, auth: &AuthClaims, uri: &str, did: &str) -> String {
    let type_uri: TypeUri = uri.parse().unwrap();
    let doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri,
        json!({ "did": did }),
    );
    let out = if uri == uris::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0 {
        handle_dids_rotate_keys(state, auth, doc).await
    } else {
        handle_dids_update(state, auth, doc).await
    };
    let body: Value = serde_json::from_slice(&out.body).unwrap();
    body.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

const LEVEL_ONE_TASKS: [&str; 5] = [
    uris::TASK_WEBVH_DIDS_UPDATE_1_0,
    uris::TASK_WEBVH_DIDS_UPDATE_1_1,
    uris::TASK_WEBVH_DIDS_UPDATE_1_2,
    uris::TASK_WEBVH_DIDS_UPDATE_1_3,
    uris::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
];

/// CONVENTIONS §3.1: a key-role identity is refused by the level-1 tasks
/// with the framework's `unsupportedVersion`.
#[tokio::test]
async fn conventions_3_1_the_level_1_tasks_refuse_a_key_role_identity() {
    let (state, _dir) = build_signing_test_app_state().await;
    let did = seed(&state, "QmRoles", level_two).await;
    for uri in LEVEL_ONE_TASKS {
        assert_eq!(
            run(&state, &admin_claims_for_context(CTX), uri, &did).await,
            "unsupportedVersion",
            "{uri}"
        );
    }
}

/// CONVENTIONS §3.1: anything claiming roles — here a bare level-2
/// declaration over a single key — is refused too, never "repaired".
#[tokio::test]
async fn conventions_3_1_a_claimed_level_is_refused_too() {
    let (state, _dir) = build_signing_test_app_state().await;
    fn claimed(did: &str) -> Value {
        let mut doc = level_one(did);
        doc["keyAssurance"] = json!({ "level": 2 });
        doc
    }
    let did = seed(&state, "QmClaim", claimed).await;
    assert_eq!(
        run(
            &state,
            &admin_claims_for_context(CTX),
            uris::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
            &did
        )
        .await,
        "unsupportedVersion"
    );
}

/// A level-1 identity still reaches the operation.
#[tokio::test]
async fn conventions_3_1_a_level_1_identity_passes_the_gate() {
    let (state, _dir) = build_signing_test_app_state().await;
    let did = seed(&state, "QmSingle", level_one).await;
    for uri in LEVEL_ONE_TASKS {
        assert_ne!(
            run(&state, &admin_claims_for_context(CTX), uri, &did).await,
            "unsupportedVersion",
            "{uri}"
        );
    }
}

/// A caller who cannot reach the DID's context learns nothing about its
/// roles: it gets the operation's not-found, as for any DID it cannot reach.
#[tokio::test]
async fn the_gate_is_no_oracle_for_a_caller_outside_the_context() {
    let (state, _dir) = build_signing_test_app_state().await;
    let roles = seed(&state, "QmRoles", level_two).await;
    let stranger = admin_claims_for_context(OTHER);
    for uri in LEVEL_ONE_TASKS {
        let code = run(&state, &stranger, uri, &roles).await;
        assert_ne!(code, "unsupportedVersion", "{uri}");
        let unknown = run(&state, &stranger, uri, "did:webvh:QmNone:host.example:x").await;
        assert_eq!(code, unknown, "{uri}");
    }
}
