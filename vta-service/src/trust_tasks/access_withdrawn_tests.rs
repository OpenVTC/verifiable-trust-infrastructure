//! Access withdrawn while a request is under way counts (VTI-ACL-001), where
//! the request does not come over HTTPS (for that, `tests/it/access_withdrawn_*`)
//! and where the wait is inside the handler.

use std::sync::Arc;

use serde_json::{Value, json};
use vti_common::acl::{
    AclEntry, DeviceBinding, Role, delete_acl_entry, get_acl_entry, store_acl_entry,
};

use super::*;
use crate::auth::standing::{ClaimsSource, with_dispatch};
use crate::test_support::{
    ResolutionHold, TestAppContext, TestAppOptions, build_test_app_holding, did_for_seed,
    sign_with_vm,
};

const HOSTED: &str = "did:web:hosted.example";
const KEY: u8 = 0x51;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Nothing,
    Revoked,
    Expired,
    DeviceDisabled,
    Reader,
}

const CHANGES: [Change; 5] = [
    Change::Nothing,
    Change::Revoked,
    Change::Expired,
    Change::DeviceDisabled,
    Change::Reader,
];

async fn apply(ctx: &TestAppContext, change: Change) {
    let mut entry = get_acl_entry(&ctx.acl_ks, HOSTED).await.unwrap().unwrap();
    match change {
        Change::Nothing => return,
        Change::Revoked => {
            delete_acl_entry(&ctx.acl_ks, HOSTED).await.unwrap();
            return;
        }
        Change::Expired => entry.expires_at = Some(1),
        Change::Reader => entry.role = Role::Reader,
        Change::DeviceDisabled => {
            let device: DeviceBinding = serde_json::from_value(json!({
                "deviceId": "dev-1", "displayName": "laptop",
                "registeredAt": "2026-01-01T00:00:00Z",
                "disabledAt": "2026-01-02T00:00:00Z",
            }))
            .unwrap();
            entry.device = Some(device);
        }
    }
    store_acl_entry(&ctx.acl_ks, &entry).await.unwrap();
}

/// An unrestricted administrator with a did:web of its own, not in the cache,
/// whose resolution `hold` controls.
async fn world(hold: Arc<ResolutionHold>) -> TestAppContext {
    let mb = did_for_seed(KEY)
        .0
        .strip_prefix("did:key:")
        .unwrap()
        .to_string();
    let vm = format!("{HOSTED}#k");
    let document = json!({
        "@context": ["https://www.w3.org/ns/did/v1"], "id": HOSTED,
        "verificationMethod": [{ "id": vm, "type": "Multikey",
            "controller": HOSTED, "publicKeyMultibase": mb }],
        "authentication": [vm], "assertionMethod": [vm],
    });
    let (_, ctx) = build_test_app_holding(
        TestAppOptions {
            provisionable_vta: true,
            preseed_did_docs: vec![(HOSTED.into(), document)],
            ..Default::default()
        },
        hold,
    )
    .await;
    store_acl_entry(&ctx.acl_ks, &AclEntry::new(HOSTED, Role::Admin, "test"))
        .await
        .unwrap();
    let resolver = ctx.state.did_resolver.as_ref().unwrap();
    resolver.remove(HOSTED).await;
    ctx
}

async fn document(ctx: &TestAppContext, uri: &str, payload: Value) -> TrustTask<Value> {
    let vta = ctx.config.read().await.vta_did.clone().unwrap();
    let mut doc = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()), "type": uri,
        "issuer": HOSTED, "recipient": vta,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(), "payload": payload,
    }))
    .unwrap();
    sign_with_vm(KEY, &format!("{HOSTED}#k"), "authentication", &mut doc);
    doc
}

/// DIDComm and TSP hand the sender they proved to the same function.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_is_decided_by_the_entry_as_it_stands_once_its_signer_is_looked_up() {
    for binding in ["didcomm", "tsp"] {
        for change in CHANGES {
            let hold = ResolutionHold::new(HOSTED);
            let ctx = Arc::new(world(hold.clone()).await);
            let new = did_for_seed(0x75).0;
            let grant = json!({ "entry": {
                "subject": new, "role": "admin", "purposes": { "scope": "any" },
                "act": { "scope": "all" }, "keys": { "scope": "all" },
                "capabilities": { "scope": "ceiling" },
            } });
            let doc = document(&ctx, vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3, grant).await;
            let body = serde_json::to_vec(&doc).unwrap();
            // On a task of its own: a held resolution blocks the one it runs on.
            let request = tokio::spawn({
                let ctx = ctx.clone();
                async move {
                    transport::with_binding(
                        binding,
                        accept_from_proven_sender(
                            &ctx.state,
                            HOSTED,
                            &body,
                            transport::TransportConfidentiality::EndToEnd,
                        ),
                    )
                    .await
                }
            });
            hold.reached().await;
            apply(&ctx, change).await;
            hold.release();
            let outcome = request.await.unwrap();

            let text = String::from_utf8_lossy(&outcome.body).to_string();
            let granted = get_acl_entry(&ctx.acl_ks, &new).await.unwrap().is_some();
            assert_eq!(
                granted,
                change == Change::Nothing,
                "{binding} {change:?}: {text}"
            );
            if change != Change::Nothing {
                assert!(
                    text.contains("permissionDenied"),
                    "{binding} {change:?}: {text}"
                );
            }
        }
    }
}

/// The answer to a held key change looks its signer up inside the handler.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_to_a_held_change_needs_access_once_its_signer_is_looked_up() {
    for change in CHANGES {
        let hold = ResolutionHold::new(HOSTED);
        let ctx = Arc::new(world(hold.clone()).await);
        let auth =
            crate::messaging::auth::auth_from_did(HOSTED, &ctx.acl_ks, &ctx.state.sessions_ks)
                .await
                .unwrap();
        let answer = json!({
            "changeId": "none", "did": HOSTED, "phase": "loaded",
            "bundleDigest": "0".repeat(64),
            "proofs": [{ "keyId": format!("{HOSTED}#k"), "signature": "z1111111" }],
        });
        let uri = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_2;
        let doc = document(&ctx, uri, answer).await;
        let request = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                with_dispatch(
                    ClaimsSource::Sender,
                    Vec::new(),
                    held_changes::handle_adopted(&ctx.state, &auth, doc),
                )
                .await
            }
        });
        hold.reached().await;
        apply(&ctx, change).await;
        hold.release();
        let text = String::from_utf8_lossy(&request.await.unwrap().body).to_string();
        // With its access as it was, the answer is refused for what it says.
        assert_eq!(
            text.contains("permissionDenied"),
            change != Change::Nothing,
            "{change:?}: {text}"
        );
        assert!(!text.contains("malformedRequest"), "{change:?}: {text}");
    }
}
