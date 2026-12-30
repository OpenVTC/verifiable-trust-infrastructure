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
    /// The rest of what the entry says.
    Capabilities,
    NamedKeys,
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
        Change::Reader
        | Change::Expired
        | Change::DeviceDisabled
        | Change::Capabilities
        | Change::NamedKeys => {
            let mut entry = get_acl_entry(&w.ctx.acl_ks, did).await.unwrap().unwrap();
            match change {
                Change::Reader => entry.role = Role::Reader,
                Change::Expired => entry.expires_at = Some(1),
                Change::Capabilities => {
                    entry.capabilities = vec![vti_common::acl::Capability::VaultRead];
                }
                Change::NamedKeys => entry.allowed_keys = Some(["another".to_string()].into()),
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

const FAR: &str = "did:web:far.example";

/// The document of a DID at another host, listing `keys`.
fn far_document(keys: &[String]) -> Value {
    let methods: Vec<Value> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({ "id": format!("{FAR}#k{i}"), "type": "Multikey",
                "controller": FAR, "publicKeyMultibase": key })
        })
        .collect();
    let ids: Vec<Value> = methods.iter().map(|m| m["id"].clone()).collect();
    json!({ "@context": ["https://www.w3.org/ns/did/v1"], "id": FAR,
        "verificationMethod": methods, "authentication": ids, "assertionMethod": ids })
}

/// A proof by the first key of [`FAR`] that it agrees to be an entry's new DID.
fn swap_proof(key: &ed25519_dalek::SigningKey, vta: &str, now: u64) -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use ed25519_dalek::Signer;
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": format!("{FAR}#k0") });
    let payload = json!({ "iss": FAR, "aud": vta, "exp": now + 300,
        "vp": { "type": ["VerifiablePresentation", "AclSwapRequest"], "holder": FAR } });
    let input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(payload.to_string())
    );
    let signature = B64.encode(key.sign(input.as_bytes()).to_bytes());
    format!("{input}.{signature}")
}

/// A world with an unrestricted administrator, where `hold` controls a look-up of
/// [`FAR`].
async fn far_world(hold: Arc<ResolutionHold>, keys: &[String]) -> (World, String) {
    let caller = did_for_seed(CALLER_KEY).0;
    let (router, ctx) = build_test_app_holding(
        TestAppOptions {
            provisionable_vta: true,
            preseed_did_docs: vec![(FAR.into(), far_document(keys))],
            ..Default::default()
        },
        hold,
    )
    .await;
    let vta = ctx.config.read().await.vta_did.clone().unwrap();
    store_acl_entry(&ctx.acl_ks, &AclEntry::new(&caller, Role::Admin, "test"))
        .await
        .unwrap();
    let token = ctx.mint_token(&caller, "admin", vec![]).await;
    ctx.state.did_resolver.as_ref().unwrap().remove(FAR).await;
    let w = World {
        router,
        ctx,
        vta,
        token,
        x: String::new(),
    };
    (w, caller)
}

/// Send `payload` as `caller`, making `change` while [`FAR`] is looked up.
async fn send_during_the_look_up(
    w: World,
    hold: &Arc<ResolutionHold>,
    (uri, payload): (&str, Value),
    caller: &str,
    change: Change,
) -> (Arc<World>, StatusCode, Value) {
    let mut doc = serde_json::from_value(unsigned(&w, uri, caller, payload)).unwrap();
    sign_as_for(CALLER_KEY, "authentication", &mut doc);
    let doc = serde_json::to_value(&doc).unwrap();
    let w = Arc::new(w);
    let request = tokio::spawn({
        let w = w.clone();
        async move { post(&w, Some(&w.token), &doc).await }
    });
    hold.reached().await;
    apply(&w, caller, change).await;
    hold.release();
    let (status, body) = request.await.unwrap();
    (w, status, body)
}

/// An entry moves to a new DID only for a session that stands once that DID is
/// looked up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_moves_only_for_a_caller_who_still_stands() {
    let key = did_for_seed(0x7a).0;
    let key = key.strip_prefix("did:key:").unwrap().to_string();
    for (change, expected) in [
        (Change::Nothing, StatusCode::OK),
        (Change::Revoked, StatusCode::FORBIDDEN),
        (Change::SessionEnded, StatusCode::FORBIDDEN),
        (Change::Reader, StatusCode::FORBIDDEN),
        (Change::Capabilities, StatusCode::FORBIDDEN),
    ] {
        let hold = ResolutionHold::new(FAR);
        let (w, caller) = far_world(hold.clone(), std::slice::from_ref(&key)).await;
        let now = vti_common::auth::session::now_epoch();
        let signing = ed25519_dalek::SigningKey::from_bytes(&[0x7a; 32]);
        let proof = swap_proof(&signing, &w.vta, now);
        let ask = json!({ "currentSubject": caller, "newSubject": FAR, "linkProof": proof });
        let task = (t::TASK_ACL_SWAP_KEY_0_1, ask);
        let (w, status, body) = send_during_the_look_up(w, &hold, task, &caller, change).await;
        let moved = get_acl_entry(&w.ctx.acl_ks, FAR).await.unwrap();
        assert_eq!(status, expected, "{change:?}: {body}");
        assert_eq!(
            moved.is_some(),
            change == Change::Nothing,
            "{change:?}: {moved:?}"
        );
    }
}

/// A document is signed only if its caller holds, once the signer is looked up,
/// what it held as it asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_document_is_signed_only_for_a_caller_who_still_holds_what_it_did() {
    let path = "m/26'/2'/0'/77'";
    let first = far_world(ResolutionHold::new("did:web:none.example"), &[])
        .await
        .0;
    let seeds = |w: &World| w.ctx.state.seed_store.clone();
    let key =
        vta_service::test_support::seed_holder_key(&first.ctx.state, path, Some("ctx1")).await;
    let seed = seeds(&first).get().await.unwrap().unwrap();
    let public = key.strip_prefix("did:key:").unwrap().to_string();
    for (change, expected) in [
        (Change::Nothing, StatusCode::OK),
        (Change::Capabilities, StatusCode::FORBIDDEN),
        (Change::NamedKeys, StatusCode::FORBIDDEN),
        (Change::Revoked, StatusCode::FORBIDDEN),
    ] {
        let hold = ResolutionHold::new(FAR);
        let (w, caller) = far_world(hold.clone(), std::slice::from_ref(&public)).await;
        // The same key in this world, which the far document lists.
        seeds(&w).set(&seed).await.unwrap();
        let same =
            vta_service::test_support::seed_holder_key(&w.ctx.state, path, Some("ctx1")).await;
        assert_eq!(same, key);
        let ask = json!({ "keyId": format!("{key}#{public}"), "document": {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": "urn:uuid:7c0e9a44-2b1d-4f6e-9a35-1d2c3b4a5e60",
            "type": ["VerifiableCredential"], "issuer": FAR,
            "validFrom": "2026-10-18T09:00:00Z",
            "credentialSubject": { "id": "did:example:subject" } } });
        let task = (t::TASK_KEYS_SIGN_DOCUMENT_0_1, ask);
        let (_, status, body) = send_during_the_look_up(w, &hold, task, &caller, change).await;
        assert_eq!(status, expected, "{change:?}: {body}");
        let signed = &body["payload"]["proof"];
        assert_eq!(
            signed.is_object(),
            change == Change::Nothing,
            "{change:?}: {body}"
        );
    }
}
