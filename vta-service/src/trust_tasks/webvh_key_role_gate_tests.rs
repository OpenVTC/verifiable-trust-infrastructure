//! The level-1 line (vta/dids/_shared/0.1 CONVENTIONS §3.1): the level-1
//! webvh tasks answer `unsupportedVersion` for a key-role identity, and only
//! to a caller who could change it.

use serde_json::{Value, json};
use trust_tasks_rs::{TrustTask, TypeUri};
use vta_key_roles::{Assurance, RoleKey, render};
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};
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
    let now = crate::clock::now();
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
        created_at: now,
        updated_at: now,
    };
    vta_webvh::webvh_store::store_did(&state.webvh_ks, &record)
        .await
        .unwrap();
    let entry = json!({ "versionId": "1-Qm", "versionTime": "2026-12-01T00:00:00Z",
        "parameters": {}, "state": document(&did) });
    crate::operations::did_webvh::log_check::store_as_verified(
        &state.webvh_ks,
        &did,
        &format!("{entry}\n"),
    )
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

const LEVEL_ONE_TASKS: [&str; 4] = [
    uris::TASK_WEBVH_DIDS_UPDATE_1_0,
    uris::TASK_WEBVH_DIDS_UPDATE_1_1,
    uris::TASK_WEBVH_DIDS_UPDATE_1_4,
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

/// The `level` an identity's summary reports (`vta/dids/get`, `list`) is
/// what its current document declares (VTI-KEY-194, VTI-KEY-197), read from
/// the same log the gates above read — so the summary and the gates cannot
/// disagree about which line an identity is on.
#[tokio::test]
async fn the_summary_level_is_the_documents_declared_level() {
    use crate::operations::dids::{DidStores, get};
    let (state, _dir) = build_signing_test_app_state().await;
    let auth = admin_claims_for_context(CTX);
    let level = |did: String| {
        let state = &state;
        let auth = &auth;
        async move {
            get(DidStores::from_state(state), auth, &did)
                .await
                .unwrap()
                .expect("held")
                .level
        }
    };
    assert_eq!(
        level(seed(&state, "QmSingle", level_one).await).await,
        Ok(1)
    );
    assert_eq!(level(seed(&state, "QmRoles", level_two).await).await, Ok(2));
    fn recoverable(did: &str) -> Value {
        let mut doc = level_two(did);
        doc["keyAssurance"] = json!({ "level": 3, "recoveryCommitment": "zQmCommit" });
        doc
    }
    assert_eq!(
        level(seed(&state, "QmThree", recoverable).await).await,
        Ok(3)
    );
}

/// A `keyAssurance` the VTA cannot read is a fault it reports, never a
/// level-1 identity it guesses (CONVENTIONS §3.1) — and never a failure of the
/// whole listing: `vta/dids/get` refuses that identity, naming the problem,
/// while `vta/dids/list` answers every other identity and names the unreadable
/// one in its response extension (the `DidSummary` `level` is required and
/// cannot carry it).
#[tokio::test]
async fn an_unreadable_declaration_is_refused_by_get_and_reported_apart_by_list() {
    let (state, _dir) = build_signing_test_app_state().await;
    let auth = admin_claims_for_context(CTX);
    fn unreadable(did: &str) -> Value {
        let mut doc = level_one(did);
        doc["keyAssurance"] = json!({ "level": 9 });
        doc
    }
    let bad = seed(&state, "QmBad", unreadable).await;
    let good = seed(&state, "QmGood", level_two).await;

    let task = |uri: &str, payload: Value| {
        TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            uri.parse::<TypeUri>().unwrap(),
            payload,
        )
    };
    let body = |out: TrustTaskOutcome| serde_json::from_slice::<Value>(&out.body).unwrap();

    let got = body(
        super::super::dids::handle_get(
            &state,
            &auth,
            task(uris::TASK_VTA_DIDS_GET_0_2, json!({ "did": bad })),
        )
        .await,
    );
    assert!(got["payload"]["code"].is_string(), "refused: {got:#}");
    assert!(got["payload"]["did"].is_null(), "{got:#}");

    let listed = body(
        super::super::dids::handle_list(
            &state,
            &auth,
            task(uris::TASK_VTA_DIDS_LIST_0_1, json!({ "contextId": CTX })),
        )
        .await,
    );
    let p = &listed["payload"];
    let dids = p["dids"].as_array().unwrap_or_else(|| panic!("{listed:#}"));
    assert_eq!(dids.len(), 1, "{listed:#}");
    assert_eq!(dids[0]["did"], good);
    assert_eq!(dids[0]["level"], 2);
    let named = &p["ext"][vta_sdk::client::UNREADABLE_DIDS_EXT];
    assert_eq!(named.as_array().map(Vec::len), Some(1), "{listed:#}");
    assert_eq!(named[0]["did"], bad);
    assert_eq!(named[0]["method"], "webvh");
    assert_eq!(named[0]["contextId"], CTX);
    assert!(
        named[0]["problem"]
            .as_str()
            .is_some_and(|p| p.contains("keyAssurance.level")),
        "{listed:#}"
    );
    // The answer conforms to the pinned response schema, extension included.
    let parsed: vta_sdk::specs::vta::dids::list::v0_1::Response =
        serde_json::from_value(p.clone()).expect("a conforming response");
    assert_eq!(parsed.dids.len(), 1);

    // Paging keeps the unreadable identity in its place: a page of one ends
    // on it (QmBad sorts first) and the next page holds the good one.
    let first = body(
        super::super::dids::handle_list(
            &state,
            &auth,
            task(
                uris::TASK_VTA_DIDS_LIST_0_1,
                json!({ "contextId": CTX, "limit": 1 }),
            ),
        )
        .await,
    );
    let first = &first["payload"];
    assert_eq!(first["dids"].as_array().map(Vec::len), Some(0), "{first:#}");
    assert_eq!(
        first["ext"][vta_sdk::client::UNREADABLE_DIDS_EXT][0]["did"],
        bad
    );
    let next = body(
        super::super::dids::handle_list(
            &state,
            &auth,
            task(
                uris::TASK_VTA_DIDS_LIST_0_1,
                json!({ "contextId": CTX, "limit": 1, "cursor": first["nextCursor"] }),
            ),
        )
        .await,
    );
    assert_eq!(next["payload"]["dids"][0]["did"], good, "{next:#}");
    assert!(next["payload"].get("ext").is_none(), "{next:#}");
}
