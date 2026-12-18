//! Coverage for `VtaClient::Transport::DIDComm` arms — each REST
//! method's DIDComm path through `session::send_and_wait`.
//!
//! Builds a `VtaClient` via `connect_didcomm` against a `TestMediator`
//! and a `TestVtaResponder` that runs as the VTA. Each test exercises
//! a single SDK method and asserts the SDK's request shape (msg_type)
//! and response decoding work end-to-end through the routing/2.0
//! forward envelope path enforced by the test mediator.
//!
//! # One request shape
//!
//! Every client method is a Trust Task: the DIDComm message type is the
//! binding envelope [`TT_ENVELOPE`] and the body is a trust-task document
//! `{ id, type, payload }`, so the responder dispatches on the *inner* `type`
//! URI (a `vta_sdk::trust_tasks::TASK_*` constant) — see [`is_tt`] /
//! [`tt_ok`]. The legacy protocol messages (#861, #884, and the inline backup
//! and `(context, scid)` webvh methods last) are gone.

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use vta_sdk::client::*;
use vta_sdk::did_key::ed25519_multibase_pubkey;
use vta_sdk::error::VtaError;
use vta_sdk::keys::{KeyOrigin, KeyStatus, KeyType};
use vta_sdk::protocols::key_management::sign::SignAlgorithm;
use vta_sdk::trust_tasks;

mod common;
// `TT_ENVELOPE` lives with the responder because that is what decides which
// replies it signs: one definition, so a test cannot dispatch under one
// envelope type and be answered unsigned under another.
use common::test_vta_responder::{ResponderReply, TT_ENVELOPE, TestVtaResponder};

// ── Trust-task envelope helpers ─────────────────────────────────────

/// True when this inbound message is a Trust Task dispatch for `tt_uri`.
///
/// The request payload is then `body["payload"]` — the JSON the SDK method
/// used to send as the whole legacy message body.
fn is_tt(msg_type: &str, body: &Value, tt_uri: &str) -> bool {
    msg_type == TT_ENVELOPE && body.get("type").and_then(Value::as_str) == Some(tt_uri)
}

/// A successful trust-task reply carrying `payload` as the result body.
fn tt_ok(tt_uri: &str, payload: Value) -> ResponderReply {
    ResponderReply::ok(
        TT_ENVELOPE,
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": format!("{tt_uri}#response"),
            "payload": payload,
        }),
    )
}

/// The catch-all every handler falls through to.
fn no_handler() -> ResponderReply {
    ResponderReply::problem_report("e.p.msg.not-found", "no handler")
}

// ── Test fixtures ───────────────────────────────────────────────────

fn did_key_from_seed(seed_byte: u8) -> (String, String) {
    let seed = [seed_byte; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let did = format!("did:key:{}", ed25519_multibase_pubkey(&pk));
    let mut buf = vec![0x80, 0x26];
    buf.extend_from_slice(&seed);
    let priv_mb = multibase::encode(multibase::Base::Base58Btc, &buf);
    (did, priv_mb)
}

/// Stand up mediator + responder + VtaClient bound to them. Returns
/// owned handles so the caller controls shutdown order. The handler
/// receives `(msg_type, body)` and returns a [`ResponderReply`].
async fn build_didcomm<F>(
    handler: F,
) -> (
    affinidi_messaging_test_mediator::TestMediatorHandle,
    TestVtaResponder,
    VtaClient,
)
where
    F: Fn(&str, &Value) -> ResponderReply + Send + Sync + 'static,
{
    common::init_tracing();
    let (client_did, client_priv) = did_key_from_seed(0x11);
    let (mediator, responder) =
        TestVtaResponder::spawn_with_mediator(vec![client_did.clone()], handler)
            .await
            .expect("responder + mediator spawn");
    let client = VtaClient::connect_didcomm(
        &client_did,
        &client_priv,
        responder.did(),
        mediator.did(),
        None,
    )
    .await
    .expect("client connects via didcomm");
    (mediator, responder, client)
}

async fn shutdown_all(
    client: VtaClient,
    responder: TestVtaResponder,
    mediator: affinidi_messaging_test_mediator::TestMediatorHandle,
) {
    client.shutdown().await;
    responder.shutdown().await;
    mediator.shutdown();
    mediator.join().await.expect("mediator joins");
}

/// One record in the canonical `keys/_shared/0.1/key-record` wire shape:
/// camelCase throughout, which is what the family publishes.
fn key_record_json(id: &str) -> Value {
    json!({
        "keyId": id,
        "derivationPath": "m/0/0",
        "keyType": "ed25519",
        "status": "active",
        "publicKey": "z6Mkpub",
        "label": null,
        "contextId": null,
        "seedId": 1,
        "origin": "derived",
        "createdAt": "2026-01-01T00:00:00Z",
        "updatedAt": "2026-01-01T00:00:00Z"
    })
}

/// The `{ key }` envelope canonical single-record responses carry.
fn key_envelope(id: &str) -> Value {
    json!({ "key": key_record_json(id) })
}

/// The same envelope for a key that arrived from outside. `origin` is what
/// tells an operator a seed restore will not bring this one back, so a fixture
/// that always said `derived` would let a broken mapping pass.
fn imported_key_envelope(id: &str) -> Value {
    let mut record = key_record_json(id);
    record["origin"] = json!("imported");
    json!({ "key": record })
}

/// A context as a **current** agent returns it — lowerCamelCase per SPEC §4.10.
///
/// Said `base_path` until #1000 folded the agent's body and left this behind, so
/// the DIDComm transport's context tests described an agent that no longer
/// existed. The casing is transport-independent: it is the Trust-Task body, not
/// a REST detail. See `vta-sdk/tests/trust_task_decode.rs`.
fn context_json(id: &str) -> Value {
    json!({
        "id": id,
        "name": "Primary",
        "did": "did:web:vta.example.com",
        "description": null,
        "basePath": "m/26'/2'/0'",
        "createdAt": "2026-01-01T00:00:00Z",
        "updatedAt": "2026-01-01T00:00:00Z"
    })
}

/// One entry in the canonical `acl/_shared/0.2/acl-entry` wire shape: every
/// authority axis explicit, RFC 3339 timestamps.
fn acl_entry_json(did: &str) -> Value {
    json!({
        "subject": did,
        "role": "admin",
        "label": "ops",
        "act": {"scope": "contexts", "contexts": ["primary"]},
        "keys": {"scope": "all"},
        "capabilities": {"scope": "ceiling"},
        "createdAt": "2023-11-14T22:13:20Z",
        "createdBy": "did:web:vta",
    })
}

/// The `{ entry }` envelope canonical single-entry responses carry.
fn acl_entry_envelope(did: &str) -> Value {
    json!({ "entry": acl_entry_json(did) })
}

// ── Discovery / VTA management ──────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supported_trust_tasks_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3) {
            tt_ok(
                trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3,
                json!({
                    "frameworkVersion": "0.6.0",
                    "supportedTypes": ["https://trusttasks.org/spec/acl/grant/0.3"]
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    // Replaces `capabilities_via_didcomm` (#1043). The property that mattered
    // there — a discovery answer survives the DIDComm round trip — is unchanged;
    // the question being asked is the one with a canonical answer.
    let tasks = client.supported_trust_tasks(&["acl/*"]).await.unwrap();
    assert_eq!(tasks.framework_version.as_deref(), Some("0.6.0"));
    assert_eq!(tasks.supported_types.len(), 1);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(
            msg_type,
            body,
            trust_tasks::TASK_MANAGEMENT_RELOAD_SERVICES_1_0,
        ) {
            tt_ok(
                trust_tasks::TASK_MANAGEMENT_RELOAD_SERVICES_1_0,
                json!({"status": "restarting"}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    assert_eq!(client.restart().await.unwrap().status, "restarting");

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_config_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_CONFIG_SHOW_0_1) {
            tt_ok(
                trust_tasks::TASK_CONFIG_SHOW_0_1,
                json!({
                    "fields": [
                        { "key": "vta_did", "value": "did:web:vta.example.com",
                          "source": "setup", "requiresRestart": false },
                        { "key": "vta_name", "value": "primary",
                          "source": "toml", "requiresRestart": false },
                        { "key": "public_url", "value": "https://vta.example.com",
                          "source": "toml", "requiresRestart": true }
                    ]
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let cfg = client.get_config().await.unwrap();
    assert_eq!(cfg.vta_name(), Some("primary"));
    assert_eq!(cfg.vta_did(), Some("did:web:vta.example.com"));

    shutdown_all(client, responder, mediator).await;
}

// ── Keys ────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_keys_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_LIST_0_5) {
            tt_ok(
                trust_tasks::TASK_KEYS_LIST_0_5,
                json!({"keys": [key_record_json("k1"), key_record_json("k2")]}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let resp = client.list_keys(None, 10, None, None).await.unwrap();
    assert_eq!(resp.keys.len(), 2);
    assert_eq!(resp.keys.len(), 2);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_key_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_SHOW_0_4) {
            assert_eq!(body["payload"]["keyId"], "k1", "{body}");
            tt_ok(trust_tasks::TASK_KEYS_SHOW_0_4, key_envelope("k1"))
        } else {
            no_handler()
        }
    })
    .await;

    let key = client.get_key("k1").await.unwrap();
    assert_eq!(key.key_id, "k1");

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_key_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_CREATE_0_4) {
            assert_eq!(body["payload"]["keyType"], "ed25519", "{body}");
            tt_ok(trust_tasks::TASK_KEYS_CREATE_0_4, key_envelope("k1"))
        } else {
            no_handler()
        }
    })
    .await;

    let req = CreateKeyRequest::new(KeyType::Ed25519);
    let resp = client.create_key(req).await.unwrap();
    assert_eq!(resp.key_id, "k1");
    assert_eq!(resp.status, KeyStatus::Active);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_via_didcomm_round_trips_payload() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_SIGN_0_3) {
            // Verify the SDK base64url-encoded the payload-to-sign (which
            // sits at `payload.payload` inside the trust-task document).
            assert_eq!(body["payload"]["payload"], "aGVsbG8");
            tt_ok(
                trust_tasks::TASK_KEYS_SIGN_0_3,
                json!({"key_id": "k1", "signature": "AQID", "algorithm": "eddsa"}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let sig = client
        .sign("k1", b"hello", SignAlgorithm::EdDSA)
        .await
        .unwrap();
    assert_eq!(sig.signature, "AQID");

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalidate_key_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_REVOKE_0_2) {
            tt_ok(
                trust_tasks::TASK_KEYS_REVOKE_0_2,
                json!({
                    "key_id": "k1",
                    "status": "revoked",
                    "updated_at": "2026-01-01T00:00:00Z"
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let resp = client.invalidate_key("k1").await.unwrap();
    assert_eq!(resp.status, KeyStatus::Revoked);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_key_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_RENAME_0_2) {
            tt_ok(
                trust_tasks::TASK_KEYS_RENAME_0_2,
                json!({"key_id": "new", "updated_at": "2026-01-01T00:00:00Z"}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let resp = client.rename_key("old", "new").await.unwrap();
    assert_eq!(resp.key_id, "new");

    shutdown_all(client, responder, mediator).await;
}

/// `import_key` is twinless — #861 left it on the legacy `rpc` path, so the
/// mock still matches the `key-management/1.0` message type.
/// A sealed carrier rides canonical `keys/import/0.5`, so it reaches TSP as
/// well as DIDComm. The multibase test below pins the other half of the fork.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sealed_import_key_via_didcomm_uses_the_canonical_task() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_IMPORT_0_5) {
            let p = &body["payload"];
            assert_eq!(p["keyType"], "ed25519", "{body}");
            assert!(p["privateKeySealed"].is_string(), "{body}");
            assert!(
                p.get("privateKeyMultibase").is_none_or(Value::is_null),
                "the cleartext carrier must never ride the canonical task: {body}"
            );
            tt_ok(trust_tasks::TASK_KEYS_IMPORT_0_5, key_envelope("imported"))
        } else {
            no_handler()
        }
    })
    .await;

    let req = ImportKeyRequest {
        key_type: KeyType::Ed25519,
        private_key_sealed: Some("-----BEGIN SEALED TRANSFER-----".into()),
        private_key_jwe: None,
        private_key_multibase: None,
        label: None,
        context_id: None,
    };
    let resp = client.import_key(req).await.unwrap();
    assert_eq!(resp.key_id, "imported");

    shutdown_all(client, responder, mediator).await;
}

/// The cleartext multibase carrier now rides the **canonical** task over
/// DIDComm, where authcrypt has sealed the envelope to the VTA's own key.
///
/// It used to fork onto `key-management/1.0/import-key`, which the VTA has
/// never routed — so this path failed with `unsupported message type` and the
/// capability existed only on paper.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multibase_import_key_via_didcomm_uses_the_canonical_task() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_IMPORT_0_5) {
            assert_eq!(
                body["payload"]["privateKeyMultibase"], "zSeed",
                "the cleartext carrier must reach the canonical task: {body}"
            );
            tt_ok(
                trust_tasks::TASK_KEYS_IMPORT_0_5,
                imported_key_envelope("imported"),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let req = ImportKeyRequest {
        key_type: KeyType::Ed25519,
        private_key_sealed: None,
        private_key_jwe: None,
        private_key_multibase: Some("zSeed".into()),
        label: None,
        context_id: None,
    };
    let resp = client.import_key(req).await.unwrap();
    assert_eq!(resp.key_id, "imported");
    assert_eq!(resp.origin, KeyOrigin::Imported);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_key_secret_via_didcomm() {
    // `keys/export-secret/0.1` — the honest name, in the keys family. This
    // used to name a URI in the seeds slice that exported no seed.
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_KEYS_EXPORT_SECRET_0_4) {
            tt_ok(
                trust_tasks::TASK_KEYS_EXPORT_SECRET_0_4,
                json!({
                    "key_id": "k1",
                    "key_type": "ed25519",
                    "public_key_multibase": "z6Mkpub",
                    "private_key_multibase": "zPriv"
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let s = client.get_key_secret("k1").await.unwrap();
    assert_eq!(s.private_key_multibase, "zPriv");

    shutdown_all(client, responder, mediator).await;
}

// ── Seeds ───────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_seeds_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_SEEDS_LIST_1_0) {
            tt_ok(
                trust_tasks::TASK_SEEDS_LIST_1_0,
                json!({
                    "seeds": [{
                        "id": 1, "status": "active",
                        "created_at": "2026-01-01T00:00:00Z", "retired_at": null
                    }],
                    "active_seed_id": 1
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let r = client.list_seeds().await.unwrap();
    assert_eq!(r.active_seed_id, 1);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotate_seed_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_SEEDS_ROTATE_1_0) {
            tt_ok(
                trust_tasks::TASK_SEEDS_ROTATE_1_0,
                json!({"previous_seed_id": 1, "new_seed_id": 2}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let r = client.rotate_seed(None).await.unwrap();
    assert_eq!(r.new_seed_id, 2);

    shutdown_all(client, responder, mediator).await;
}

// ── ACL ─────────────────────────────────────────────────────────────

/// The whole ACL slice rides Trust Tasks as of #884 — the last four methods
/// (`list`, `show`, `update`, `change-role`) that #861 left on the legacy
/// `acl-management/1.0/*` messages. The legacy surface is where client and
/// maintainer drifted apart unnoticed: `get-acl` answered the flat stored row
/// while the client parsed `{ entry }`, so `pnm acl get` over DIDComm failed
/// with `missing field 'entry'` against a VTA whose REST route was correct.
///
/// `acl/list/0.4` names the filter `context` and requires its `direction`;
/// 0.1's `scope` is refused by the schema.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_acl_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_ACL_LIST_0_4) {
            let payload = &body["payload"];
            assert_eq!(
                payload["context"], "ctx-a",
                "canonical filter member: {body}"
            );
            assert_eq!(payload["direction"], "actingIn", "{body}");
            assert!(
                payload.get("scope").is_none(),
                "0.1's `scope` must not be sent: {body}"
            );
            tt_ok(
                trust_tasks::TASK_ACL_LIST_0_4,
                json!({"entries": [acl_entry_json("did:key:zAdmin")]}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let r = client.list_acl(Some("ctx-a")).await.unwrap();
    assert_eq!(r.entries.len(), 1);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_acl_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_ACL_SHOW_0_3) {
            assert_eq!(body["payload"]["subject"], "did:key:zAdmin", "{body}");
            tt_ok(
                trust_tasks::TASK_ACL_SHOW_0_3,
                acl_entry_envelope("did:key:zAdmin"),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let entry = client.get_acl("did:key:zAdmin").await.unwrap();
    assert_eq!(entry.did, "did:key:zAdmin");

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_acl_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_ACL_GRANT_0_3) {
            tt_ok(
                trust_tasks::TASK_ACL_GRANT_0_3,
                acl_entry_envelope("did:key:zAdmin"),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let req = CreateAclRequest::new("did:key:zAdmin", "admin");
    let resp = client.create_acl(req).await.unwrap();
    assert_eq!(resp.did, "did:key:zAdmin");

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_acl_via_didcomm_returns_unit() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_ACL_REVOKE_0_3) {
            // rpc_tt_void path: any non-rejection reply works; the SDK
            // doesn't deserialize the payload for unit-returning calls.
            tt_ok(trust_tasks::TASK_ACL_REVOKE_0_3, json!({}))
        } else {
            no_handler()
        }
    })
    .await;

    client.delete_acl("did:key:zAdmin").await.unwrap();

    shutdown_all(client, responder, mediator).await;
}

/// Every member the caller set has to reach the maintainer. The pre-#884
/// DIDComm leg hand-built three of them (`subject`, `label`, `scopes`) and
/// dropped the rest, so an operator narrowing an approver or a key filter over
/// DIDComm silently changed nothing — the response still echoed a fine-looking
/// entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_acl_via_didcomm_carries_every_member() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_ACL_SHOW_0_3) {
            // The context move is read against the stored entry (`primary`).
            tt_ok(
                trust_tasks::TASK_ACL_SHOW_0_3,
                acl_entry_envelope("did:key:zAdmin"),
            )
        } else if is_tt(msg_type, body, trust_tasks::TASK_ACL_UPDATE_0_3) {
            let p = &body["payload"];
            assert_eq!(p["subject"], "did:key:zAdmin", "{body}");
            // `primary` → `ctx-a` is lateral: widen to the union here, narrow
            // with `acl/revoke` next.
            assert_eq!(
                p["act"],
                json!({"scope": "contexts", "contexts": ["primary", "ctx-a"]}),
                "{body}"
            );
            assert_eq!(p["stepUp"]["approver"], "did:key:zApprover", "{body}");
            assert_eq!(p["stepUp"]["require"], "delegated", "{body}");
            assert_eq!(
                p["approve"],
                json!({"scope": "contexts", "contexts": ["ctx-b"]}),
                "{body}"
            );
            assert_eq!(
                p["approveCapabilities"],
                json!({"scope": "ceiling"}),
                "{body}"
            );
            assert_eq!(
                p["keys"],
                json!({"scope": "listed", "keys": ["tenant-key-a"]}),
                "{body}"
            );
            tt_ok(
                trust_tasks::TASK_ACL_UPDATE_0_3,
                acl_entry_envelope("did:key:zAdmin"),
            )
        } else if is_tt(msg_type, body, trust_tasks::TASK_ACL_REVOKE_0_3) {
            assert_eq!(
                body["payload"]["revocation"],
                json!({"kind": "act", "act": {"scope": "contexts", "contexts": ["ctx-a"]}}),
                "{body}"
            );
            tt_ok(
                trust_tasks::TASK_ACL_REVOKE_0_3,
                acl_entry_envelope("did:key:zAdmin"),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let req = UpdateAclRequest {
        label: None,
        allowed_contexts: Some(vec!["ctx-a".into()]),
        step_up_approver: Some("did:key:zApprover".into()),
        // Still on the wire type, and still serialized — but a real VTA now
        // *refuses* this field rather than storing it (the per-entry override
        // raised an `[auth.step_up]` floor, and the floors are retired). The
        // responder here is a mock that accepts anything, so this asserts
        // serialization only. Don't read it as end-to-end support.
        step_up_require: Some("delegated".into()),
        approve_scope: Some(vta_sdk::acl::ApproveScope::Contexts(vec!["ctx-b".into()])),
        allowed_keys: Some(Some(vec!["tenant-key-a".into()])),
        capabilities: None,
        purposes: None,
        attestation_grants: None,
    };
    client.update_acl("did:key:zAdmin", req).await.unwrap();

    shutdown_all(client, responder, mediator).await;
}

/// The client must send `change-role` over a message type the router
/// actually handles. Adding the client method without registering the
/// DIDComm arm compiles cleanly and fails only at runtime with
/// "unsupported message type" — which is precisely what happened while
/// this task was being split out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn change_acl_role_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_ACL_CHANGE_ROLE_0_3) {
            // The compare-and-swap has to reach the maintainer, or the
            // check it exists for cannot run.
            let p = &body["payload"];
            assert_eq!(p["fromRole"], "reader", "fromRole must be sent: {body}");
            assert_eq!(p["toRole"], "application", "toRole must be sent: {body}");
            tt_ok(
                trust_tasks::TASK_ACL_CHANGE_ROLE_0_3,
                acl_entry_envelope("did:key:zAdmin"),
            )
        } else {
            no_handler()
        }
    })
    .await;

    client
        .change_acl_role(
            "did:key:zAdmin",
            vta_sdk::client::ChangeAclRoleRequest {
                from_role: "reader".into(),
                to_role: "application".into(),
                reason: None,
            },
        )
        .await
        .unwrap();

    shutdown_all(client, responder, mediator).await;
}

/// `swap_acl` declares `currentSubject`, and a DIDComm client already proves
/// that DID by sending — so it fills it in rather than making the caller repeat
/// it. `newSubject` comes from the presentation's own `iss`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn swap_acl_via_didcomm_infers_the_sending_did() {
    // The presentation is built by the SDK's own producer, so the `iss` the
    // client reads back is the one a real rotation would carry.
    let new_key = SigningKey::from_bytes(&[0x22; 32]);
    let new_did = format!(
        "did:key:{}",
        ed25519_multibase_pubkey(&new_key.verifying_key().to_bytes())
    );
    let (sender_did, _) = did_key_from_seed(0x11);

    let (expect_sender, expect_new) = (sender_did.clone(), new_did.clone());
    let (mediator, responder, client) = build_didcomm(move |msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_ACL_SWAP_KEY_0_1) {
            let p = &body["payload"];
            assert_eq!(p["currentSubject"], expect_sender.as_str(), "{body}");
            assert_eq!(p["newSubject"], expect_new.as_str(), "{body}");
            assert!(p["linkProof"].is_string(), "{body}");
            tt_ok(
                trust_tasks::TASK_ACL_SWAP_KEY_0_1,
                json!({
                    "entry": acl_entry_json(&expect_new),
                    "previousSubject": expect_sender.as_str(),
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let presentation = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
        &new_key,
        &new_did,
        responder.did(),
        1_000,
        300,
        None,
    );
    let entry = client
        .swap_acl(SwapAclRequest::new(presentation))
        .await
        .unwrap();
    assert_eq!(entry.did, new_did);

    shutdown_all(client, responder, mediator).await;
}

// ── WebVH DIDs ──────────────────────────────────────────────────────

/// `webvh/dids/update/1.0` keys on the DID, which is why the `(context_id,
/// scid)` method could never move off the legacy protocol message — and why
/// that call had no TSP path at all. The body's members ride *beside* `did`:
/// the maintainer reads them back with `serde(flatten)`, so a nested body
/// deserializes into an update that changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_did_webvh_by_did_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_0) {
            let p = &body["payload"];
            assert_eq!(p["did"], "did:webvh:Qabc:host:slug", "{body}");
            assert_eq!(p["document"]["id"], "did:webvh:Qabc:host:slug", "{body}");
            assert_eq!(p["ttl"], 3600, "body members must not nest: {body}");
            tt_ok(
                trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_0,
                json!({
                    "did": "did:webvh:Qabc:host:slug",
                    "newVersionId": "2-z",
                    "newScid": "Qabc",
                    "newLogEntry": "{}",
                    "updateKeysCount": 1,
                    "preRotationKeyCount": 0,
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let body = vta_sdk::protocols::did_management::update::UpdateDidWebvhBody {
        document: Some(json!({"id": "did:webvh:Qabc:host:slug"})),
        ttl: Some(3600),
        ..Default::default()
    };
    let r = client
        .update_did_webvh_by_did("did:webvh:Qabc:host:slug", body)
        .await
        .unwrap();
    assert_eq!(r.new_version_id, "2-z");

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotate_did_webvh_keys_by_did_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0) {
            let p = &body["payload"];
            assert_eq!(p["did"], "did:webvh:Qabc:host:slug", "{body}");
            assert_eq!(p["preRotationCount"], 2, "{body}");
            tt_ok(
                trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
                json!({
                    "did": "did:webvh:Qabc:host:slug",
                    "newVersionId": "3-z",
                    "newScid": "Qabc",
                    "newLogEntry": "{}",
                    "updateKeysCount": 1,
                    "preRotationKeyCount": 2,
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let body = vta_sdk::protocols::did_management::update::RotateDidWebvhKeysBody {
        pre_rotation_count: Some(2),
        ..Default::default()
    };
    let r = client
        .rotate_did_webvh_keys_by_did("did:webvh:Qabc:host:slug", body)
        .await
        .unwrap();
    assert_eq!(r.pre_rotation_key_count, 2);

    shutdown_all(client, responder, mediator).await;
}

// ── WebVH servers ───────────────────────────────────────────────────

/// The domain relay is the last webvh read to reach TSP — it had no published
/// task until dtgwg-trust-tasks-tf#171, and `rpc`'s TSP arm is an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_webvh_server_domains_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_WEBVH_SERVERS_DOMAINS_0_1) {
            assert_eq!(body["payload"]["serverId"], "primary-host", "{body}");
            tt_ok(
                trust_tasks::TASK_WEBVH_SERVERS_DOMAINS_0_1,
                json!({
                    "domains": [{
                        "name": "did.example.com",
                        "status": "active",
                        "defaultDomain": true,
                        "createdAt": "2026-03-01T00:00:00Z"
                    }],
                    "default": "did.example.com"
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let r = client
        .list_webvh_server_domains("primary-host")
        .await
        .unwrap();
    assert_eq!(r.domains.len(), 1);
    assert_eq!(
        r.domains[0].created_at.as_deref(),
        Some("2026-03-01T00:00:00Z")
    );

    shutdown_all(client, responder, mediator).await;
}

/// Relabelling a registered server rides `webvh/servers/register/1.0` — the
/// canonical task #850 folded add + update into. A payload with no `did` is the
/// label-only patch; the maintainer refuses to create a registration from one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_webvh_server_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_WEBVH_SERVERS_REGISTER_1_0) {
            let p = &body["payload"];
            assert_eq!(p["id"], "s1", "{body}");
            assert_eq!(p["label"], "primary", "{body}");
            assert!(
                p.get("did").is_none_or(Value::is_null),
                "a label-only patch must not claim a did: {body}"
            );
            tt_ok(
                trust_tasks::TASK_WEBVH_SERVERS_REGISTER_1_0,
                json!({
                    "id": "s1",
                    "did": "did:web:host.example",
                    "label": "primary",
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-02T00:00:00Z",
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let record = client
        .update_webvh_server(
            "s1",
            UpdateWebvhServerRequest {
                label: Some("primary".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(record.label.as_deref(), Some("primary"));

    shutdown_all(client, responder, mediator).await;
}

// ── Contexts ────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_contexts_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_CONTEXTS_LIST_1_0) {
            tt_ok(
                trust_tasks::TASK_CONTEXTS_LIST_1_0,
                json!({"contexts": [context_json("primary")]}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let r = client.list_contexts().await.unwrap();
    assert_eq!(r.contexts.len(), 1);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_context_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_CONTEXTS_CREATE_1_0) {
            tt_ok(
                trust_tasks::TASK_CONTEXTS_CREATE_1_0,
                context_json("primary"),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let req = CreateContextRequest::new("primary", "Primary");
    client.create_context(req).await.unwrap();

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_context_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_CONTEXTS_DELETE_1_2) {
            assert_eq!(body["payload"]["force"], true);
            tt_ok(
                trust_tasks::TASK_CONTEXTS_DELETE_1_2,
                json!({ "id": "primary", "deleted": true }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    client.delete_context("primary", true).await.unwrap();

    shutdown_all(client, responder, mediator).await;
}

// ── Audit ───────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_audit_retention_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_AUDIT_GET_RETENTION_1_0) {
            tt_ok(
                trust_tasks::TASK_AUDIT_GET_RETENTION_1_0,
                json!({"retention_days": 90}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let r = client.get_audit_retention().await.unwrap();
    assert_eq!(r.retention_days, 90);

    shutdown_all(client, responder, mediator).await;
}

// ── DID templates ───────────────────────────────────────────────────

fn template_record_json(name: &str) -> Value {
    json!({
        "schemaVersion": 1,
        "name": name,
        "kind": "custom",
        "description": null,
        "methods": [],
        "requiredVars": [],
        "optionalVars": {},
        "defaults": {},
        "document": {"id": "{DID}"},
        "scope": {"type": "global"},
        "createdAt": 1_700_000_000_u64,
        "updatedAt": 1_700_000_000_u64,
        "createdBy": "did:web:vta"
    })
}

/// DIDComm template management is dispatched as a Trust Task: the SDK sends the
/// binding-envelope type carrying `{type: vta/did-templates/list/2.0, payload}`,
/// and the VTA replies with a trust-task document whose `payload` is the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_did_templates_via_didcomm() {
    // 3.0, because that is what the client now sends for reads: a 2.0 read
    // refuses to return a `schemaVersion` 2 template (it cannot express one),
    // so a client pinned to 2.0 could not see post-quantum templates at all.
    // A responder still scripted for 2.0 answers `no handler`, which is this
    // test noticing the client moved.
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_DID_TEMPLATES_LIST_3_1) {
            tt_ok(
                trust_tasks::TASK_DID_TEMPLATES_LIST_3_1,
                json!({"templates": [template_record_json("custom-1")]}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let r = client.list_did_templates().await.unwrap();
    assert_eq!(r.len(), 1);

    shutdown_all(client, responder, mediator).await;
}

// ── WebVH ────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_dids_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_VTA_DIDS_LIST_0_1) {
            tt_ok(
                trust_tasks::TASK_VTA_DIDS_LIST_0_1,
                json!({"dids": [{
                    "did": "did:webvh:abc:example.com",
                    "method": "webvh",
                    "contextId": "ctx",
                    "level": 1,
                    "primary": false,
                    "deactivated": false,
                    "alsoKnownAs": [],
                    "createdAt": "2026-11-17T10:00:00Z",
                    "updatedAt": "2026-11-17T10:00:00Z"
                }]}),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let r = client
        .list_dids(&vta_sdk::client::DidListFilter::default())
        .await
        .unwrap();
    assert_eq!(r.len(), 1);

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_did_webvh_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(msg_type, body, trust_tasks::TASK_WEBVH_DIDS_DELETE_1_0) {
            tt_ok(trust_tasks::TASK_WEBVH_DIDS_DELETE_1_0, json!({}))
        } else {
            no_handler()
        }
    })
    .await;

    client.delete_did_webvh("did:webvh:abc").await.unwrap();

    shutdown_all(client, responder, mediator).await;
}

// ── Error mapping through the rpc layer ─────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_keys_problem_report_maps_to_typed_error() {
    let (mediator, responder, client) = build_didcomm(|_msg_type, _body| {
        ResponderReply::problem_report("e.p.msg.unauthorized", "expired token")
    })
    .await;

    let err = client.list_keys(None, 10, None, None).await.unwrap_err();
    assert!(matches!(err, VtaError::Auth(_)), "got {err:?}");

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_keys_unknown_problem_code_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|_msg_type, _body| {
        ResponderReply::problem_report("e.custom.weird", "domain-specific")
    })
    .await;

    let err = client.list_keys(None, 10, None, None).await.unwrap_err();
    match err {
        VtaError::DidcommRemote { code, .. } => assert_eq!(code, "e.custom.weird"),
        other => panic!("expected DidcommRemote, got {other:?}"),
    }

    shutdown_all(client, responder, mediator).await;
}

// ── Unsupported-transport branches ──────────────────────────────────

/// The wrapping key is `keys/import-wrapping-key/0.1`, a Trust Task reachable
/// over DIDComm too — it used to be REST-only and refused here as an
/// unsupported transport.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_wrapping_key_dispatches_the_trust_task_via_didcomm() {
    let (mediator, responder, client) = build_didcomm(|msg_type, body| {
        if is_tt(
            msg_type,
            body,
            trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_3,
        ) {
            // 0.3 also carries the wrapping key's X-Wing and ML-KEM-1024
            // encapsulation keys, which a producer sealing v2 / v3 seals to.
            let (_, kem) = vta_sdk::sealed_transfer::derive_xwing_keypair(&[7u8; 32]);
            let (_, ml_kem) = vta_sdk::sealed_transfer::derive_mlkem1024_keypair(&[7u8; 32]);
            tt_ok(
                trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_3,
                json!({
                    "wrappingKey": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
                    "keyId": "k1",
                    "expiresAt": "2026-09-27T09:11:00Z",
                    "kemKey": kem.to_wire(),
                    "mlKem1024Key": ml_kem.to_wire(),
                }),
            )
        } else {
            no_handler()
        }
    })
    .await;

    let key = client.get_wrapping_key().await.expect("a wrapping key");
    assert_eq!(key.key_id.as_str(), "k1");
    assert!(key.wrapping_key.starts_with("did:key:z6Mk"));
    assert!(
        key.ml_kem1024_key.is_some(),
        "0.3 answers the ML-KEM-1024 key"
    );

    shutdown_all(client, responder, mediator).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_via_didcomm_without_rest_url_is_unsupported_transport() {
    let (mediator, responder, client) = build_didcomm(|_, _| ResponderReply::Drop).await;

    // `connect_didcomm` was called with `rest_url: None`, so the
    // DIDComm transport's `health()` arm rejects with
    // `UnsupportedTransport`.
    let err = client.health().await.unwrap_err();
    assert!(
        matches!(err, VtaError::UnsupportedTransport(_)),
        "got {err:?}"
    );

    shutdown_all(client, responder, mediator).await;
}

// ── check_auth: DIDComm-side always returns true ────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_auth_via_didcomm_always_true() {
    let (mediator, responder, client) = build_didcomm(|_, _| ResponderReply::Drop).await;

    // Documented behavior: DIDComm sessions are always authenticated.
    assert!(client.check_auth().await.unwrap());

    shutdown_all(client, responder, mediator).await;
}

// ── Receive-leg health on a DIDComm-only session (#2753) ────────────

/// A DIDComm session whose replies stop arriving trips the same breaker a TSP
/// one does: `REPLY_TIMEOUT_BREAKER` reply timeouts in a row and
/// `replies_not_arriving()` — on the client and every clone of it — and any
/// reply, a refusal included, closes it again. The timeout itself stays the
/// DIDComm timeout it always was (no D4 on DIDComm, so nothing to stop).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn didcomm_reply_timeouts_trip_receive_health_and_a_reply_resets_it() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};

    const DROP: u8 = 0;
    const ANSWER: u8 = 1;
    const REFUSE: u8 = 2;
    let mode = Arc::new(AtomicU8::new(DROP));
    let handler_mode = Arc::clone(&mode);
    let (mediator, responder, client) = build_didcomm(move |msg_type, body| {
        if !is_tt(msg_type, body, trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3) {
            return no_handler();
        }
        match handler_mode.load(Ordering::SeqCst) {
            // The VTA's reply never reaches the client: an inbox not collected.
            DROP => ResponderReply::Drop,
            ANSWER => tt_ok(
                trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3,
                json!({ "frameworkVersion": "0.6.0", "supportedTypes": [] }),
            ),
            _ => no_handler(),
        }
    })
    .await;
    let clone = client.clone();
    let discover = || {
        client.dispatch_trust_task(
            trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3,
            json!({ "patterns": ["acl/*"] }),
            2,
        )
    };

    assert_eq!(client.receive_health(), ReceiveLegHealth::default());
    for n in 1..=REPLY_TIMEOUT_BREAKER {
        assert!(!client.receive_health().replies_not_arriving());
        let err = discover().await.expect_err("no reply arrives");
        assert!(
            matches!(err, VtaError::DidcommTransport(ref m) if m.contains("timeout waiting for DIDComm response")),
            "the DIDComm timeout is returned unchanged: {err:?}"
        );
        assert!(err.is_reply_timeout(), "{err:?}");
        assert_eq!(client.receive_health().consecutive_reply_timeouts, n);
    }
    let health = clone.receive_health();
    assert!(
        health.replies_not_arriving(),
        "shared by clones: {health:?}"
    );
    assert!(health.since_last_timeout.is_some());
    assert!(health.since_last_reply.is_none());

    // A refusal is a reply: the leg works again.
    mode.store(REFUSE, Ordering::SeqCst);
    discover().await.expect_err("refused");
    assert!(!clone.receive_health().replies_not_arriving());
    assert_eq!(client.receive_health().consecutive_reply_timeouts, 0);

    // One more timeout counts from zero; an answer resets it.
    mode.store(DROP, Ordering::SeqCst);
    discover().await.expect_err("no reply arrives");
    assert_eq!(client.receive_health().consecutive_reply_timeouts, 1);
    mode.store(ANSWER, Ordering::SeqCst);
    discover().await.expect("answered");
    let health = client.receive_health();
    assert_eq!(health.consecutive_reply_timeouts, 0);
    assert!(health.since_last_reply.is_some());

    drop(clone);
    shutdown_all(client, responder, mediator).await;
}

// ── Session lifecycle: sequential reuse must not duel (#290 / #296) ──

/// Two sequential `connect → use → close` cycles for the **same** client DID
/// against one mediator must not overlap. If a cycle leaked its session (no
/// `shutdown()`), the next cycle's session would fight it on the mediator
/// (`Duplicate WebSocket connection: closing old session …`) and the
/// round-trip would time out. [`VtaClient::with_didcomm`] guarantees
/// `shutdown()` on scope exit, so both cycles complete cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_didcomm_sequential_cycles_for_same_did_do_not_duel() {
    common::init_tracing();
    let (client_did, client_priv) = did_key_from_seed(0x11);

    // One persistent mediator + VTA responder for both cycles.
    let (mediator, responder) = TestVtaResponder::spawn_with_mediator(
        vec![client_did.clone()],
        |msg_type: &str, body: &Value| {
            // Any round-tripping task will do — this test is about session
            // lifecycle, not about what was asked. Discovery is used because it
            // needs no state on the responder.
            if is_tt(msg_type, body, trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3) {
                tt_ok(
                    trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3,
                    json!({
                        "frameworkVersion": "0.6.0",
                        "supportedTypes": ["https://trusttasks.org/spec/acl/grant/0.3"]
                    }),
                )
            } else {
                no_handler()
            }
        },
    )
    .await
    .expect("responder + mediator spawn");

    for cycle in 0..2u8 {
        let caps = VtaClient::with_didcomm(
            &client_did,
            &client_priv,
            responder.did(),
            mediator.did(),
            None,
            |client| async move { client.supported_trust_tasks(&["acl/*"]).await },
        )
        .await
        .unwrap_or_else(|e| panic!("cycle {cycle} round-trip failed — leaked-session duel? {e:?}"));
        assert_eq!(caps.supported_types.len(), 1, "cycle {cycle}");
    }

    responder.shutdown().await;
    mediator.shutdown();
    mediator.join().await.expect("mediator joins");
}

// ── Provision runner shuts its session down on the error path (#300) ──

/// The `provision_client` DIDComm runner opens its own setup-key
/// [`DIDCommSession`] internally (not via [`VtaClient`]), so it owns the
/// `shutdown()` obligation. Before the fix it dropped the session on the
/// error path, tripping the `LeakGuard` `debug_assert!` (#292/#300) in
/// debug builds.
///
/// Drive one provisioning flight whose VTA denies the request
/// (`e.p.msg.forbidden`): the round-trip returns `Err`, and the runner
/// must still have shut the session down — reaching this assertion at
/// all (no `LeakGuard` panic) is the regression check. The acceptance
/// criterion in #300 is exactly "a debug-build provisioning run against
/// the mock VTA does not trip the LeakGuard."
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provision_admin_rotation_didcomm_shuts_session_down_on_error() {
    use vta_sdk::protocols::provision_integration_management::CANONICAL_PROVISION_INTEGRATION;
    use vta_sdk::provision_client::{ProvisionAsk, provision_admin_rotation_via_didcomm};

    common::init_tracing();
    // The setup DID the operator would have enrolled via `pnm acl create`.
    let (setup_did, setup_priv) = did_key_from_seed(0x11);

    let (mediator, responder) = TestVtaResponder::spawn_with_mediator(
        vec![setup_did.clone()],
        |msg_type: &str, _body: &Value| {
            if msg_type == CANONICAL_PROVISION_INTEGRATION {
                // Deny — exercises the runner's error path, which must
                // still shut the session down before returning.
                ResponderReply::problem_report("e.p.msg.forbidden", "denied for test")
            } else {
                no_handler()
            }
        },
    )
    .await
    .expect("responder + mediator spawn");

    let ask = ProvisionAsk::vta_admin_rotated("test-context");
    let result = provision_admin_rotation_via_didcomm(
        &setup_did,
        &setup_priv,
        responder.did(),
        mediator.did(),
        &ask,
    )
    .await;

    // The VTA denied the request, so the round-trip fails — but reaching
    // this line (no LeakGuard panic from a dropped, un-shut-down session)
    // is the actual regression assertion for #300.
    assert!(
        result.is_err(),
        "expected the denying VTA to fail the round-trip"
    );

    responder.shutdown().await;
    mediator.shutdown();
    mediator.join().await.expect("mediator joins");
}
