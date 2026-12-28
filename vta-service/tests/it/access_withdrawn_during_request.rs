//! A caller's authority is read again when a request is about to act, not only
//! when it starts (VTI-ACL-001, VTI-ACL-004). Each test changes the
//! caller's access while its request is under way, and asserts that the request
//! is decided by what stands now.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use vta_sdk::provision_integration::http::AdminScope;
use vta_sdk::trust_tasks as t;
use vta_service::test_support::{
    ResolutionHold, TestAppOptions, build_test_app_holding, did_for_seed, sign_as_for, sign_with_vm,
};
use vti_common::acl::{AclEntry, DeviceBinding, Role, get_acl_entry, store_acl_entry};
use vti_common::auth::session::{delete_session, list_sessions};

use super::signing_as_another_subject::{CALLER, CTX, World, admin, caller, post, unsigned, world};

const HOSTED: &str = "did:web:hosted.example";
const CALLER_KEY: u8 = 0x51;
const OPERATOR: u8 = 0x31;

/// How the caller's access changes while its request is under way.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Nothing,
    Revoked,
    OneContext,
    Reader,
    Expired,
    DeviceDisabled,
    SessionEnded,
}

async fn apply(w: &World, did: &str, change: Change) {
    let operator = did_for_seed(OPERATOR).0;
    let token = w.ctx.mint_token(&operator, "admin", vec![]).await;
    let task = |uri: &str, payload: Value| {
        let mut doc = serde_json::from_value(unsigned(w, uri, &operator, payload)).unwrap();
        sign_as_for(OPERATOR, "authentication", &mut doc);
        serde_json::to_value(&doc).unwrap()
    };
    let doc = match change {
        Change::Nothing => return,
        Change::Revoked => task(
            t::TASK_ACL_REVOKE_0_3,
            json!({ "subject": did, "revocation": { "kind": "entry" } }),
        ),
        Change::OneContext => task(
            t::TASK_ACL_REVOKE_0_3,
            json!({ "subject": did, "revocation": {
                "kind": "act", "act": { "scope": "contexts", "contexts": ["ctx1"] } } }),
        ),
        Change::Reader | Change::Expired | Change::DeviceDisabled => {
            let mut entry = get_acl_entry(&w.ctx.acl_ks, did).await.unwrap().unwrap();
            match change {
                Change::Reader => entry.role = Role::Reader,
                Change::Expired => entry.expires_at = Some(1),
                _ => {
                    let device: DeviceBinding = serde_json::from_value(json!({
                        "deviceId": "dev-1", "displayName": "laptop",
                        "registeredAt": "2026-01-01T00:00:00Z",
                        "disabledAt": "2026-01-02T00:00:00Z",
                    }))
                    .unwrap();
                    entry.device = Some(device);
                }
            }
            store_acl_entry(&w.ctx.acl_ks, &entry).await.unwrap();
            return;
        }
        Change::SessionEnded => {
            for session in list_sessions(&w.ctx.sessions_ks).await.unwrap() {
                if session.did == did {
                    delete_session(&w.ctx.sessions_ks, &session.session_id)
                        .await
                        .unwrap();
                }
            }
            return;
        }
    };
    let (status, body) = post(w, Some(&token), &doc).await;
    assert_eq!(status, StatusCode::OK, "{change:?}: {body}");
}

/// Post `bytes`, making `change` while the request is under way.
async fn post_during(
    w: &World,
    path: &str,
    token: &str,
    bytes: Vec<u8>,
    change: Change,
) -> (StatusCode, Value) {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    let body = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|chunk| (chunk, rx))
    });
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.9")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from_stream(body))
        .unwrap();
    let (head, last) = bytes.split_at(bytes.len() - 1);
    let (first, second) = head.split_at(head.len() / 2);
    let sender = async {
        // The channel holds one chunk, so the second is taken only by a server
        // that has read the first. A server that refused early has dropped the
        // body: its answer is what the test looks at.
        let _ = tx.send(Ok(Bytes::copy_from_slice(first))).await;
        let _ = tx.send(Ok(Bytes::copy_from_slice(second))).await;
        apply(w, &caller(), change).await;
        let _ = tx.send(Ok(Bytes::copy_from_slice(last))).await;
        drop(tx);
    };
    let (response, ()) = tokio::join!(w.router.clone().oneshot(request), sender);
    let response = response.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn grant_administrator(subject: &str) -> Value {
    json!({ "entry": {
        "subject": subject, "role": "admin", "purposes": { "scope": "any" },
        "act": { "scope": "all" }, "keys": { "scope": "all" },
        "capabilities": { "scope": "ceiling" },
    } })
}

/// A world whose caller is an unrestricted administrator with a did:web of its
/// own, whose resolution `hold` controls.
async fn hosted_world(hold: Arc<ResolutionHold>) -> (World, String) {
    let mb = did_for_seed(CALLER_KEY)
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
    let (router, ctx) = build_test_app_holding(
        TestAppOptions {
            provisionable_vta: true,
            preseed_did_docs: vec![(HOSTED.into(), document)],
            ..Default::default()
        },
        hold,
    )
    .await;
    let vta = ctx.config.read().await.vta_did.clone().unwrap();
    store_acl_entry(&ctx.acl_ks, &AclEntry::new(HOSTED, Role::Admin, "test"))
        .await
        .unwrap();
    let token = ctx.mint_token(HOSTED, "admin", vec![]).await;
    // Not from the cache, as for a key it has not seen.
    ctx.state
        .did_resolver
        .as_ref()
        .unwrap()
        .remove(HOSTED)
        .await;
    let w = World {
        router,
        ctx,
        vta,
        token: token.clone(),
        x: String::new(),
    };
    (w, token)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_changed_during_a_look_up_counts() {
    for (change, refused) in [
        (Change::Nothing, None),
        (Change::Revoked, Some(StatusCode::UNAUTHORIZED)),
        (Change::Expired, Some(StatusCode::UNAUTHORIZED)),
        (Change::DeviceDisabled, Some(StatusCode::UNAUTHORIZED)),
        (Change::SessionEnded, Some(StatusCode::UNAUTHORIZED)),
        (Change::OneContext, Some(StatusCode::FORBIDDEN)),
        (Change::Reader, Some(StatusCode::FORBIDDEN)),
    ] {
        let hold = ResolutionHold::new(HOSTED);
        let (w, token) = hosted_world(hold.clone()).await;
        let new = did_for_seed(0x75).0;
        let mut doc = serde_json::from_value(unsigned(
            &w,
            t::TASK_ACL_GRANT_0_3,
            HOSTED,
            grant_administrator(&new),
        ))
        .unwrap();
        sign_with_vm(
            CALLER_KEY,
            &format!("{HOSTED}#k"),
            "authentication",
            &mut doc,
        );
        let doc = serde_json::to_value(&doc).unwrap();

        // On a task of its own: a held resolution blocks the one it runs on.
        let w = Arc::new(w);
        let request = tokio::spawn({
            let w = w.clone();
            async move { post(&w, Some(&token), &doc).await }
        });
        hold.reached().await;
        apply(&w, HOSTED, change).await;
        hold.release();
        let (status, body) = request.await.unwrap();

        let stored = get_acl_entry(&w.ctx.acl_ks, &new).await.unwrap();
        match refused {
            None => {
                assert_eq!(status, StatusCode::OK, "{change:?}: {body}");
                assert!(stored.is_some(), "{change:?}");
            }
            Some(expected) => {
                assert_eq!(status, expected, "{change:?}: {body}");
                assert!(stored.is_none(), "{change:?}: {stored:?}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_is_decided_by_the_entry_as_it_stands_once_it_is_read() {
    for (change, expected) in [
        (Change::Nothing, StatusCode::OK),
        (Change::Revoked, StatusCode::UNAUTHORIZED),
        (Change::SessionEnded, StatusCode::UNAUTHORIZED),
        (Change::Reader, StatusCode::FORBIDDEN),
    ] {
        let w = world(AdminScope::Context, admin()).await;
        let token = w.ctx.mint_token(&caller(), "admin", vec![CTX.into()]).await;
        let payload = json!({ "keyType": "ed25519", "contextId": CTX, "label": "new" });
        let mut doc =
            serde_json::from_value(unsigned(&w, t::TASK_KEYS_CREATE_0_1, &caller(), payload))
                .unwrap();
        sign_as_for(CALLER, "authentication", &mut doc);
        let bytes = serde_json::to_vec(&doc).unwrap();
        let (status, body) = post_during(&w, "/trust-tasks", &token, bytes, change).await;
        assert_eq!(status, expected, "{change:?}: {body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_enrolment_is_decided_by_the_entry_as_it_stands_once_it_is_read() {
    let challenge = json!({ "did": "did:web:any.example" });
    let submit = json!({
        "did": "did:web:any.example", "ceremonyId": "none", "credentialId": "AA",
        "publicKeyMultibase": "z6Mk", "coseAlgorithm": -7, "attestationObject": "AA",
        "clientDataJSON": "AA", "authenticatorData": "AA", "transports": [],
    });
    for (path, body) in [
        ("/did/verification-methods/passkey/challenge", &challenge),
        ("/did/verification-methods/passkey", &submit),
    ] {
        for (change, expected) in [
            (Change::Nothing, None),
            (Change::Revoked, Some(StatusCode::UNAUTHORIZED)),
            (Change::SessionEnded, Some(StatusCode::UNAUTHORIZED)),
            (Change::Reader, Some(StatusCode::FORBIDDEN)),
        ] {
            let w = world(AdminScope::Context, admin()).await;
            {
                let mut config = w.ctx.config.write().await;
                config.services.webauthn = true;
                config.public_url = Some("https://vta.example.com".into());
            }
            let token = w.ctx.mint_token(&caller(), "admin", vec![CTX.into()]).await;
            let bytes = serde_json::to_vec(body).unwrap();
            let (status, answer) = post_during(&w, path, &token, bytes, change).await;
            match expected {
                Some(expected) => assert_eq!(status, expected, "{path} {change:?}: {answer}"),
                // Refused for what it asks, not for who asks.
                None => assert!(
                    ![401, 403, 422].contains(&status.as_u16()),
                    "{path}: {status} {answer}"
                ),
            }
        }
    }
}
