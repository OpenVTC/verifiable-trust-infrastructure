//! `vta/webvh/dids/update/1.4` through the handler, on a DID this VTA minted:
//! an X-Wing key that versions 1.2 and 1.3 derived from the DID's X25519
//! key-agreement secret is refused `derivedXWingKey`, and `xwingKeyAgreement:
//! false` removes it (update 1.4, X-Wing item 4).

use hpke::{Kem as KemTrait, Serializable, kem::XWing};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use trust_tasks_rs::{TrustTask, TypeUri};
use vta_sdk::sealed_transfer::XWingPublicKey;
use vta_sdk::sealed_transfer::xwing_vm::{XWING_KEY_AGREEMENT_TYPE, encode_public_key_multibase};

use super::*;
use crate::acl::Role;

const CONTEXT: &str = "sealing";
const UPDATE_1_4: &str = "https://trusttasks.org/spec/vta/webvh/dids/update/1.4";

fn super_admin() -> AuthClaims {
    AuthClaims {
        did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into(),
        role: Role::Admin,
        allowed_contexts: vec![],
        session_id: "internal:test".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".into()],
        acr: String::new(),
    }
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("response is JSON")
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)
        .pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

async fn update(state: &AppState, payload: Value) -> TrustTaskOutcome {
    let uri: TypeUri = UPDATE_1_4.parse().expect("task uri");
    let doc = TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload);
    handle_dids_update(state, &super_admin(), doc).await
}

/// The latest entry's `state`, exactly as published.
async fn head_state(state: &AppState, did: &str) -> Value {
    let log = vta_webvh::webvh_store::get_did_log(&state.webvh_ks, did)
        .await
        .unwrap()
        .expect("a log");
    let last = log.lines().rfind(|l| !l.trim().is_empty()).unwrap();
    serde_json::from_str::<Value>(last).unwrap()["state"].clone()
}

/// The X-Wing public key update 1.2 and 1.3 derived from `x25519_secret`
/// (`vta-sealed-transfer/v2/kem-from-x25519-ka`), rebuilt here because the SDK
/// keeps only the recogniser.
fn derived_xwing(x25519_secret: &[u8]) -> XWingPublicKey {
    let mut h = Sha256::new();
    h.update(b"vta-sealed-transfer/v2/kem-from-x25519-ka\0");
    h.update(x25519_secret);
    let (_, pk) = <XWing as KemTrait>::derive_keypair(h.finalize().as_slice());
    let key = XWingPublicKey::from_bytes(&pk.to_bytes()).unwrap();
    assert!(
        vta_sdk::sealed_transfer::xwing_key_is_derived_from_key_agreement(
            x25519_secret.try_into().unwrap(),
            &key
        )
    );
    key
}

#[tokio::test]
async fn a_derived_xwing_key_is_refused_and_false_removes_it() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, CONTEXT, "Sealing")
        .await
        .unwrap();
    let did = {
        use crate::operations::did_webvh::{
            CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
        };
        let config = state.config.read().await;
        let resolver = state.did_resolver.as_ref().unwrap();
        let deps = CreateDidWebvhDeps::from_app_state(&state, &config, resolver);
        create_did_webvh(
            &deps,
            &super_admin(),
            CreateDidWebvhParams {
                context_id: CONTEXT.into(),
                server_id: None,
                url: Some("https://sealing.example/".into()),
                path_mode: Default::default(),
                domain: None,
                label: None,
                portable: false,
                add_mediator_service: false,
                add_tsp_service: Some(false),
                additional_services: None,
                pre_rotation_count: 0,
                did_document: None,
                did_log: None,
                set_primary: false,
                pre_derived: None,
                signing_key_id: None,
                ka_key_id: None,
                template: None,
                template_context: None,
                template_vars: Default::default(),
                is_vta_identity: false,
                did_method: None,
                scid_also_known_as: Some(false),
            },
            "test",
        )
        .await
        .expect("a DID")
        .did
    };

    // The DID's X25519 key-agreement key, as this VTA holds it.
    let head = head_state(&state, &did).await;
    let ka_id = head["keyAgreement"][0].as_str().unwrap().to_string();
    let record: vta_sdk::keys::KeyRecord = state
        .keys_ks
        .get(crate::keys::store_key(&ka_id))
        .await
        .unwrap()
        .expect("the key-agreement record");
    let key = crate::operations::key_custody::derive_record_key(
        &state.contexts_ks,
        &state.keys_ks,
        &state.key_engine,
        &state.audit_sink,
        "test",
        &record,
        "test",
    )
    .await
    .unwrap();
    let secret = key.x25519_secret().unwrap().get_private_bytes().to_vec();

    let mut with_derived = head.clone();
    with_derived["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": format!("{did}#key-xwing"),
            "type": XWING_KEY_AGREEMENT_TYPE,
            "controller": did,
            "publicKeyMultibase": encode_public_key_multibase(&derived_xwing(&secret)),
        }));
    with_derived["keyAgreement"]
        .as_array_mut()
        .unwrap()
        .push(json!(format!("{did}#key-xwing")));

    let refused = update(&state, json!({ "did": did, "document": with_derived })).await;
    assert_eq!(
        code(&refused),
        "vta/webvh/dids/update:derivedXWingKey",
        "{}",
        body(&refused)
    );

    // `false` removes it: the head stays as it was, so nothing is published.
    let removed = update(
        &state,
        json!({ "did": did, "document": with_derived, "xwingKeyAgreement": false }),
    )
    .await;
    assert_eq!(
        code(&removed),
        "vta/webvh/dids/update:noChange",
        "{}",
        body(&removed)
    );
}
