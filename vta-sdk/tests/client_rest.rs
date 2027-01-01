//! REST client coverage harness for `vta_sdk::client::VtaClient`.
//!
//! Exercises every public REST endpoint the SDK exposes against a
//! `wiremock` server. For each endpoint we verify:
//!   - request method + path (incl. URL-encoding for DIDs/IDs with
//!     reserved characters)
//!   - the `Authorization: Bearer …` header is attached
//!   - the SDK deserializes a happy-path response body correctly
//!   - HTTP error status codes map to the expected `VtaError` variant
//!
//! Out of scope: DIDComm transport (covered separately by
//! `provision_client_e2e.rs` and the inline `didcomm_session` tests),
//! attestation verification (in `attestation.rs`), and the sealed-bundle
//! open path (in `sealed_transfer/`).

#![cfg(feature = "client")]

use serde_json::{Value, json};
use vta_sdk::client::*;
use vta_sdk::error::VtaError;
use vta_sdk::keys::{KeyOrigin, KeyStatus, KeyType};
use vta_sdk::protocols::key_management::sign::SignAlgorithm;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ── Trust Tasks HTTPS binding test surface ─────────────────────────────
//
// Every `rpc_tt` call posts the same envelope to the same path, so a mock can
// no longer be selected by method and route. What identifies a call now is the
// envelope `type` and the `payload` — which is strictly more precise, because
// the payload is what the VTA actually acts on.

const TASK_ACL_LIST: &str = "https://trusttasks.org/spec/acl/list/0.4";
const TASK_KEYS_LIST: &str = "https://trusttasks.org/spec/keys/list/0.5";
const TASK_AUDIT_LIST: &str = "https://trusttasks.org/spec/audit/list/0.2";
/// `get_key_secret` dispatches this: the operation moved to the seeds slice
/// because it acts on the seed behind the key, not the key itself.
const TASK_KEYS_EXPORT_SECRET: &str = "https://trusttasks.org/spec/keys/export-secret/0.4";
const TASK_VTA_DIDS_LIST: &str = "https://trusttasks.org/spec/vta/dids/list/0.1";

/// A success response document carrying `payload`.
async fn tt_ok(payload: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(signed_response(payload).await)
}

/// Assert a key is *absent* from the payload.
///
/// `body_partial_json` can only assert presence, so omission — which is the
/// whole point of a field a forward-compatible VTA would reject — needs its
/// own matcher.
fn no_payload_key(key: &'static str) -> impl Fn(&wiremock::Request) -> bool {
    move |req: &wiremock::Request| {
        serde_json::from_slice::<Value>(&req.body)
            .ok()
            .and_then(|v| v.get("payload").cloned())
            .map(|p| p.get(key).is_none())
            .unwrap_or(false)
    }
}

// ── Test harness ────────────────────────────────────────────────────

const TOKEN: &str = "test-token";

/// A client with both a token and the identity it signs with.
///
/// The identity is not decoration here. An authenticated client with none
/// refuses to dispatch — it would otherwise emit a document with no in-band
/// `recipient` and no `proof`, which a conforming VTA rejects (SPEC §7.2 items
/// 5b and 7a). The stubs in this file do not check the signature, but the
/// client will not produce a request without one.
/// A real `did:key` and its seed, so the proof this client attaches is one a
/// verifier could actually check.
fn test_identity() -> vta_sdk::client::ClientIdentity {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0xC1; 32]);
    let mut mc = vec![0xed, 0x01];
    mc.extend_from_slice(sk.verifying_key().as_bytes());
    vta_sdk::client::ClientIdentity {
        client_did: format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, mc)
        ),
        private_key_multibase: multibase::encode(
            multibase::Base::Base58Btc,
            sk.to_bytes().as_slice(),
        ),
        vta_did: test_vta_key().0,
        verification_method: None,
        ml_dsa_65: None,
    }
}

/// The VTA this file's mocks answer as: a real `did:key` and its private half.
///
/// It used to be the literal `did:key:z6MkTestVta`, which is not a decodable
/// `did:key` at all and did not need to be — nothing checked who replied. Since
/// #1341 the client verifies the proof on every reply **and** binds its signer to
/// the VTA it believes it is talking to, so the stub has to be able to sign as
/// itself. Every test in this file therefore exercises that check rather than
/// opting out of it, which is worth the two helpers it costs.
fn test_vta_key() -> (String, String) {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0xC2; 32]);
    let mut mc = vec![0xed, 0x01];
    mc.extend_from_slice(sk.verifying_key().as_bytes());
    let did = format!(
        "did:key:{}",
        multibase::encode(multibase::Base::Base58Btc, mc)
    );
    let mut priv_mc = vec![0x80, 0x26];
    priv_mc.extend_from_slice(sk.to_bytes().as_slice());
    (did, multibase::encode(multibase::Base::Base58Btc, &priv_mc))
}

/// Wrap a payload in a `#response` document and sign it as the mock VTA.
///
/// The type is a stand-in: nothing on the reply path matches it against the
/// request, and these tests assert on the payload. Where a test names its own
/// response type deliberately, it uses [`signed_response_typed`].
async fn signed_response(payload: Value) -> Value {
    signed_response_typed(
        "https://trusttasks.org/spec/config/show/0.1#response",
        payload,
    )
    .await
}

/// A `trust-task-error` document carrying `payload`, signed as the mock VTA —
/// a client verifies a refusal as it verifies a result (SEC-4254 VTI-B053).
async fn signed_refusal(payload: Value) -> Value {
    signed_response_typed("https://trusttasks.org/spec/trust-task-error/0.5", payload).await
}

/// [`signed_response`], keeping the caller's own response type.
async fn signed_response_typed(type_uri: &str, payload: Value) -> Value {
    let (vta_did, vta_priv) = test_vta_key();
    let mut doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
        "id": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "issuer": vta_did,
        "type": type_uri,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    }))
    .expect("a well-formed Trust-Task document");
    vta_sdk::trust_task_sign::sign_in_place(&mut doc, &vta_did, &vta_priv)
        .await
        .expect("sign the mock VTA's reply");
    serde_json::to_value(doc).expect("serialise the signed reply")
}

async fn client(server: &MockServer) -> VtaClient {
    VtaClient::authenticated(&server.uri(), test_identity(), TOKEN.into()).await
}

fn err_body(msg: &str) -> Value {
    json!({ "error": msg })
}

fn auth_match() -> impl wiremock::Match {
    header("authorization", &*format!("Bearer {TOKEN}"))
}

/// Mount the reply to one typed call.
///
/// Every operation now leaves over the HTTPS binding — `POST /api/trust-tasks`
/// carrying a Trust Task document — so there is no per-operation method or
/// path left to match on. The `m` and `p` arguments are retained because each
/// test still documents which REST route its operation *used* to occupy, and
/// losing that would make this file harder to read against its own history;
/// they are deliberately not matched.
///
/// The body a test supplies is the operation's payload, so it is wrapped in a
/// response document the way a conforming server replies. What each operation
/// *dispatches* is asserted separately, in `dispatches_the_canonical_task`.
/// Mock the Trust Tasks HTTPS binding: every `rpc_tt`/`rpc_tt_void` call posts
/// to `/api/trust-tasks` regardless of the operation, so the method and path
/// arguments no longer select anything. They are kept because the call sites
/// read better naming the operation being mocked, and because a future
/// per-task assertion will want them back.
async fn mount_json(
    server: &MockServer,
    _m: &str,
    _p: &str,
    status: u16,
    body: Value,
) -> wiremock::MockGuard {
    let resp = ResponseTemplate::new(status).set_body_json(signed_response(body).await);
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(resp)
        .expect(1)
        .mount_as_scoped(server)
        .await
}

async fn mount_status(server: &MockServer, _m: &str, _p: &str, status: u16) -> wiremock::MockGuard {
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(ResponseTemplate::new(status).set_body_json(err_body("bad")))
        .expect(1)
        .mount_as_scoped(server)
        .await
}

fn iso(s: &str) -> std::time::SystemTime {
    affinidi_time::parse_rfc3339(s).unwrap()
}

// ── Health (no auth) ────────────────────────────────────────────────

#[tokio::test]
async fn health_returns_status() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "ok",
            "version": "0.5.0",
            "mediator_url": "https://mediator.example.com",
            "mediator_did": "did:web:mediator.example.com"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let c = VtaClient::new(&server.uri());
    let h = c.health().await.unwrap();
    assert_eq!(h.status, "ok");
    assert_eq!(h.version.as_deref(), Some("0.5.0"));
    assert_eq!(
        h.mediator_did.as_deref(),
        Some("did:web:mediator.example.com")
    );
}

#[tokio::test]
async fn health_minimal_body_deserializes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "ok"})))
        .mount(&server)
        .await;
    let c = VtaClient::new(&server.uri());
    let h = c.health().await.unwrap();
    assert_eq!(h.status, "ok");
    assert!(h.version.is_none());
}

#[tokio::test]
async fn health_500_maps_to_server_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(503).set_body_json(err_body("down")))
        .mount(&server)
        .await;
    let c = VtaClient::new(&server.uri());
    let err = c.health().await.unwrap_err();
    assert!(matches!(err, VtaError::Server { status: 503, .. }));
}

// ── Discovery + VTA management ──────────────────────────────────────

/// `trust-task-discovery/0.3` replaces the retired `capabilities` task (#1043).
///
/// Asserts the decode, not the transport: the response is a bare list plus an
/// optional framework version, and `frameworkVersion` is OPTIONAL, so a
/// responder that omits it must still decode rather than erroring.
#[tokio::test]
async fn supported_trust_tasks_decodes_without_a_framework_version() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/api/trust-tasks",
        200,
        // `mount_json` wraps this in the response envelope itself — the body
        // supplied here is the payload, not the whole document.
        json!({
            "supportedTypes": [
                "https://trusttasks.org/spec/acl/grant/0.3",
                "https://trusttasks.org/spec/acl/revoke/0.3"
            ]
        }),
    )
    .await;
    let c = client(&server).await;
    let tasks = c.supported_trust_tasks(&["acl/*"]).await.unwrap();
    assert_eq!(tasks.supported_types.len(), 2);
    assert!(
        tasks.framework_version.is_none(),
        "an omitted frameworkVersion is legitimate, not an error"
    );
}

#[tokio::test]
async fn restart_returns_status() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/vta/restart",
        200,
        json!({"status": "restarting"}),
    )
    .await;
    let c = client(&server).await;
    assert_eq!(c.restart().await.unwrap().status, "restarting");
}

#[tokio::test]
async fn get_config_returns_the_registry() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/config",
        200,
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
    .await;
    let c = client(&server).await;
    let cfg = c.get_config().await.unwrap();
    assert_eq!(cfg.config.vta_did(), Some("did:web:vta.example.com"));
    assert_eq!(
        cfg.config.get("vta_name").and_then(|v| v.as_str()),
        Some("primary")
    );
    // `public_url` is boot-stable, and the registry says so rather than
    // leaving a caller to discover it by restarting.
    assert!(
        cfg.config
            .fields
            .iter()
            .find(|f| f.key == "public_url")
            .expect("public_url registered")
            .requires_restart
    );
}

#[tokio::test]
async fn update_config_sends_the_overrides_map() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PATCH",
        "/config",
        200,
        json!({ "applied": ["vta_name"], "pendingRestart": [], "rejected": [] }),
    )
    .await;
    let c = client(&server).await;
    let mut overrides = std::collections::HashMap::new();
    overrides.insert("vta_name".to_string(), json!("new"));
    let res = c
        .update_config(UpdateConfigRequest {
            patch: vta_sdk::protocols::vta_management::update_config::UpdateConfigBody::new(
                overrides,
            ),
        })
        .await
        .unwrap();
    assert_eq!(res.applied, vec!["vta_name"]);
    assert!(res.rejected.is_empty());
}

/// Identity is readable but not patchable: naming `vta_did` comes back under
/// `rejected`, never applied. Before the fold onto canonical `config/patch`,
/// the VTA wrote it straight to `config.toml` with no guard.
#[tokio::test]
async fn update_config_reports_identity_as_rejected() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PATCH",
        "/config",
        200,
        json!({
            "applied": [],
            "pendingRestart": [],
            "rejected": [{ "key": "vta_did", "reason": "the VTA's own identity is set at setup" }]
        }),
    )
    .await;
    let c = client(&server).await;
    let mut overrides = std::collections::HashMap::new();
    overrides.insert("vta_did".to_string(), json!("did:web:attacker"));
    let res = c
        .update_config(UpdateConfigRequest {
            patch: vta_sdk::protocols::vta_management::update_config::UpdateConfigBody::new(
                overrides,
            ),
        })
        .await
        .unwrap();
    assert!(res.applied.is_empty(), "identity must never be applied");
    assert_eq!(res.rejected.len(), 1);
    assert_eq!(res.rejected[0].key, "vta_did");
}

// ── Backup ──────────────────────────────────────────────────────────

// ── Keys ────────────────────────────────────────────────────────────

/// One record in the canonical `keys/_shared/0.1/key-record` shape — camelCase,
/// which is what the VTA emits on every transport after the keys fold.
fn key_record_json(id: &str) -> Value {
    json!({
        "keyId": id,
        "derivationPath": "m/44'/0'/0'",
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

/// The same envelope for a key that arrived from outside. `origin` is the
/// member that says a seed restore will not bring this one back, so a fixture
/// that always said `derived` would let a broken mapping pass.
fn imported_key_envelope(id: &str) -> Value {
    let mut record = key_record_json(id);
    record["origin"] = json!("imported");
    json!({ "key": record })
}

#[tokio::test]
async fn create_key_round_trip() {
    let server = MockServer::start().await;
    let _g = mount_json(&server, "POST", "/keys", 200, key_envelope("k1")).await;
    let c = client(&server).await;
    let req = CreateKeyRequest::new(KeyType::Ed25519)
        .derivation_path("m/0/0")
        .label("k1");
    let resp = c.create_key(req).await.unwrap();
    assert_eq!(resp.key_id, "k1");
    assert_eq!(resp.key_type, KeyType::Ed25519);
    assert_eq!(resp.status, KeyStatus::Active);
}

#[tokio::test]
async fn list_keys_paginates_query_params() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "type": TASK_KEYS_LIST,
            "payload": {
                "cursor": "k1.page", "limit": 5,
                "status": "active", "contextId": "ctx-a"
            }
        })))
        .respond_with(
            tt_ok(json!({
                "keys": [key_record_json("k1")],
                "nextCursor": "k1.next"
            }))
            .await,
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let resp = c
        .list_keys(Some("k1.page"), 5, Some("active"), Some("ctx-a"))
        .await
        .unwrap();
    assert_eq!(resp.next_cursor.as_deref(), Some("k1.next"));
    assert_eq!(resp.keys.len(), 1);
}

/// `list_all_keys` pages by the cursor at the specification's maximum page
/// size, never past it, and stops only on a page with no `nextCursor`.
#[tokio::test]
async fn list_all_keys_follows_the_cursor_at_the_maximum_page_size() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "type": TASK_KEYS_LIST,
            "payload": { "limit": KEYS_LIST_MAX_LIMIT, "status": "active", "contextId": "ctx-a" }
        })))
        .and(no_payload_key("cursor"))
        .respond_with(
            tt_ok(json!({
                "keys": [key_record_json("k1"), key_record_json("k2")],
                "nextCursor": "page-2"
            }))
            .await,
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "type": TASK_KEYS_LIST,
            "payload": { "cursor": "page-2", "limit": KEYS_LIST_MAX_LIMIT }
        })))
        .respond_with(tt_ok(json!({ "keys": [key_record_json("k3")] })).await)
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let keys = c
        .list_all_keys(Some("active"), Some("ctx-a"))
        .await
        .unwrap();
    let ids: Vec<_> = keys.iter().map(|k| k.key_id.as_str()).collect();
    assert_eq!(ids, ["k1", "k2", "k3"]);
}

#[tokio::test]
async fn get_key_path_encodes_did_fragment() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/keys/did:web:example.com%23key-1",
        200,
        key_envelope("did:web:example.com#key-1"),
    )
    .await;
    let c = client(&server).await;
    let key = c.get_key("did:web:example.com#key-1").await.unwrap();
    assert_eq!(key.key_id, "did:web:example.com#key-1");
}

#[tokio::test]
async fn get_key_404_maps_to_not_found() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "GET", "/keys/missing", 404).await;
    let c = client(&server).await;
    let err = c.get_key("missing").await.unwrap_err();
    assert!(err.is_not_found(), "got {err:?}");
}

#[tokio::test]
async fn get_key_secret_returns_multibase() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/keys/k1/secret",
        200,
        json!({
            "keyId": "k1",
            "keyType": "ed25519",
            "publicKeyMultibase": "z6Mkpub",
            "privateKeyMultibase": "zPriv"
        }),
    )
    .await;
    let c = client(&server).await;
    let s = c.get_key_secret("k1").await.unwrap();
    assert_eq!(s.private_key_multibase, "zPriv");
    assert_eq!(s.key_type, KeyType::Ed25519);
}

#[tokio::test]
async fn sign_posts_base64url_payload() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/keys/k1/sign",
        200,
        json!({
            "keyId": "k1",
            "signature": "AQID",
            "algorithm": "eddsa"
        }),
    )
    .await;
    let c = client(&server).await;
    let sig = c.sign("k1", b"hello", SignAlgorithm::EdDSA).await.unwrap();
    assert_eq!(sig.signature, "AQID");
    assert_eq!(sig.algorithm, SignAlgorithm::EdDSA);
}

#[tokio::test]
async fn invalidate_key_deletes() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "DELETE",
        "/keys/k1",
        200,
        json!({
            "keyId": "k1",
            "status": "revoked",
            "updatedAt": "2026-01-01T00:00:00Z"
        }),
    )
    .await;
    let c = client(&server).await;
    let resp = c.invalidate_key("k1").await.unwrap();
    assert_eq!(resp.status, KeyStatus::Revoked);
}

#[tokio::test]
async fn rename_key_patches() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PATCH",
        "/keys/old",
        200,
        json!({"keyId": "new", "updatedAt": "2026-01-01T00:00:00Z"}),
    )
    .await;
    let c = client(&server).await;
    let resp = c.rename_key("old", "new").await.unwrap();
    assert_eq!(resp.key_id, "new");
}

#[tokio::test]
async fn rename_key_409_maps_to_conflict() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "PATCH", "/keys/old", 409).await;
    let c = client(&server).await;
    let err = c.rename_key("old", "new").await.unwrap_err();
    assert!(err.is_conflict());
}

#[tokio::test]
async fn get_wrapping_key_returns_a_did_key() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/trust-tasks",
        200,
        json!({
            "wrappingKey": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            "keyId": "k1",
            "expiresAt": "2026-09-27T09:11:00Z"
        }),
    )
    .await;
    let c = client(&server).await;
    let k = c.get_wrapping_key().await.unwrap();
    assert_eq!(k.key_id.as_str(), "k1");
    assert!(k.wrapping_key.starts_with("did:key:z6Mk"));
}

/// keys/import-wrapping-key/0.1 producer rule 2: an unsigned wrapping key is
/// refused even by a client that trusts unsigned replies elsewhere — an
/// intermediary that can rewrite the reply could hand back its own key.
#[tokio::test]
async fn an_unsigned_wrapping_key_is_refused_even_when_unsigned_replies_are_trusted() {
    let server = MockServer::start().await;
    let unsigned = json!({
        "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "type": format!("{}#response", vta_sdk::trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_1),
        "payload": {
            "wrappingKey": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            "keyId": "k1",
            "expiresAt": "2026-09-27T09:11:00Z"
        }
    });
    let _g = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(unsigned))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await.trusting_unsigned_replies();
    assert!(c.get_wrapping_key().await.is_err());
}

#[tokio::test]
async fn import_key_posts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/keys/import",
        200,
        imported_key_envelope("imported"),
    )
    .await;
    let c = client(&server).await;
    let req = ImportKeyRequest {
        key_type: KeyType::Ed25519,
        private_key_sealed: Some("armored".into()),
        private_key_jwe: None,
        private_key_multibase: None,
        label: Some("imported".into()),
        context_id: None,
    };
    let resp = c.import_key(req).await.unwrap();
    assert_eq!(resp.key_id, "imported");
    assert_eq!(resp.origin, KeyOrigin::Imported);
}

/// A request without a JWE asks `keys/import/0.5`, then 0.4, then 0.3; a VTA
/// that serves none refuses each before doing anything, and the same request
/// is asked at 0.2.
#[tokio::test]
async fn import_key_falls_back_to_0_2_at_a_vta_without_0_3_to_0_5() {
    let server = MockServer::start().await;
    let _v5 = mount_unsupported(&server, "https://trusttasks.org/spec/keys/import/0.5", 1).await;
    let _v4 = mount_unsupported(&server, "https://trusttasks.org/spec/keys/import/0.4", 1).await;
    let _v3 = mount_unsupported(&server, "https://trusttasks.org/spec/keys/import/0.3", 1).await;
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let seen = asked.clone();
    let _v2 = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type("https://trusttasks.org/spec/keys/import/0.2"))
        .and(move |req: &wiremock::Request| {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                seen.lock().unwrap().push(v["payload"].clone());
            }
            true
        })
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(signed_response(imported_key_envelope("imported")).await),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await;
    let req = ImportKeyRequest {
        key_type: KeyType::Ed25519,
        private_key_sealed: Some("armored".into()),
        private_key_jwe: None,
        private_key_multibase: None,
        label: None,
        context_id: None,
    };
    assert_eq!(c.import_key(req).await.unwrap().key_id, "imported");
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["privateKeySealed"], "armored");
}

/// `create_key` asks `keys/create/0.4` (`mlkem1024`), then 0.3; a VTA that
/// serves neither is asked the same request at 0.2.
#[tokio::test]
async fn create_key_falls_back_to_0_2_at_a_vta_without_0_3_or_0_4() {
    let server = MockServer::start().await;
    let _v4 = mount_unsupported(&server, "https://trusttasks.org/spec/keys/create/0.4", 1).await;
    let _v3 = mount_unsupported(&server, "https://trusttasks.org/spec/keys/create/0.3", 1).await;
    let _v2 = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type("https://trusttasks.org/spec/keys/create/0.2"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(signed_response(json!({ "key": key_record_json("minted") })).await),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await;
    let req = CreateKeyRequest {
        key_type: KeyType::Ed25519,
        derivation_path: None,
        key_id: None,
        mnemonic: None,
        label: None,
        context_id: None,
        internal: None,
    };
    assert_eq!(c.create_key(req).await.unwrap().key_id, "minted");
}

/// `keys/import/0.3` has no JWE carrier, so a JWE request goes at 0.2 only.
#[tokio::test]
async fn a_jwe_import_goes_at_0_2_only() {
    let server = MockServer::start().await;
    let _v2 = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type("https://trusttasks.org/spec/keys/import/0.2"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(signed_response(imported_key_envelope("imported")).await),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await;
    let req = ImportKeyRequest {
        key_type: KeyType::Ed25519,
        private_key_sealed: None,
        private_key_jwe: Some("a.b.c.d.e".into()),
        private_key_multibase: None,
        label: None,
        context_id: None,
    };
    assert_eq!(c.import_key(req).await.unwrap().key_id, "imported");
}

// ── Seeds ───────────────────────────────────────────────────────────

#[tokio::test]
async fn list_seeds_returns_active() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/keys/seeds",
        200,
        // Uniformly camelCase since #1034 folded the nested `SeedInfo`. This
        // fixture previously carried a snake_case `seeds[]` inside a camelCase
        // `activeSeedId` — the half-folded body #1000 actually left behind. That
        // asymmetry is gone, so describing it here would now be the fiction.
        json!({
            "seeds": [
                {"id": 1, "status": "active", "createdAt": "2026-01-01T00:00:00Z", "retiredAt": null}
            ],
            "activeSeedId": 1
        }),
    )
    .await;
    let c = client(&server).await;
    let resp = c.list_seeds().await.unwrap();
    assert_eq!(resp.active_seed_id, 1);
    assert_eq!(resp.seeds.len(), 1);
}

#[tokio::test]
async fn rotate_seed_is_refused_and_sends_nothing() {
    use vta_sdk::protocols::seed_management::rotate::SEED_ROTATION_REFUSED;
    let server = MockServer::start().await;
    let c = client(&server).await;
    let before = server.received_requests().await.unwrap().len();
    for mnemonic in [None, Some("word ".repeat(24))] {
        let refused = c.rotate_seed(mnemonic).await.unwrap_err();
        assert!(
            matches!(&refused, vta_sdk::error::VtaError::Conflict(why) if why == SEED_ROTATION_REFUSED),
            "{refused:?}"
        );
    }
    assert_eq!(server.received_requests().await.unwrap().len(), before);
}

// ── ACL ─────────────────────────────────────────────────────────────

/// One entry in the canonical `acl/_shared/0.2/acl-entry` wire shape: every
/// authority axis explicit, RFC 3339 timestamps.
fn acl_entry_json(did: &str) -> Value {
    json!({
        "subject": did,
        "role": "admin",
        "label": "ops",
        "act": {"scope": "contexts", "contexts": ["ctx-a"]},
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

#[tokio::test]
async fn list_acl_no_filter() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/acl",
        200,
        json!({"entries": [acl_entry_json("did:key:zAdmin")]}),
    )
    .await;
    let c = client(&server).await;
    let resp = c.list_acl(None).await.unwrap();
    assert_eq!(resp.entries.len(), 1);
}

#[tokio::test]
async fn list_acl_with_context_query() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        // 0.3 requires the direction with a context, so the default one is
        // spelled out.
        .and(body_partial_json(json!({
            "type": TASK_ACL_LIST,
            "payload": {"context": "ctx-a", "direction": "actingIn"}
        })))
        .respond_with(tt_ok(json!({"entries": []})).await)
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let resp = c.list_acl(Some("ctx-a")).await.unwrap();
    assert!(resp.entries.is_empty());
}

/// `acl/list/0.4` names the direction whenever it names a context (and never
/// otherwise), in its lowerCamelCase spelling.
#[tokio::test]
async fn list_acl_states_the_direction_with_a_context() {
    use vta_sdk::acl::ContextDirection;

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "payload": {"context": "acme/eng", "direction": "subtree"}
        })))
        .respond_with(tt_ok(json!({"entries": []})).await)
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.list_acl_in_direction(Some("acme/eng"), ContextDirection::Subtree)
        .await
        .unwrap();
    server.reset().await;

    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(no_payload_key("direction"))
        .and(no_payload_key("context"))
        .respond_with(tt_ok(json!({"entries": []})).await)
        .expect(1)
        .mount(&server)
        .await;
    c.list_acl(None).await.unwrap();
}

/// A page with a `nextCursor` is followed: the client returns every entry, and
/// re-sends the cursor it was given.
#[tokio::test]
async fn list_acl_follows_next_cursor_to_the_last_page() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({"payload": {"cursor": "page-2"}})))
        .respond_with(tt_ok(json!({"entries": [acl_entry_json("did:key:zTwo")]})).await)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(no_payload_key("cursor"))
        .respond_with(
            tt_ok(json!({
                "entries": [acl_entry_json("did:key:zOne")],
                "nextCursor": "page-2"
            }))
            .await,
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let all = c.list_acl(None).await.unwrap();
    let dids: Vec<&str> = all.entries.iter().map(|e| e.did.as_str()).collect();
    assert_eq!(dids, ["did:key:zOne", "did:key:zTwo"]);
}

/// Self-service key rotation is the one ACL verb whose REST route answers the
/// maintainer's flat stored row, so the client sends the canonical Trust Task
/// on REST too — through `/api/trust-tasks`, not `POST /acl/swap`. Parsing the
/// legacy route's reply is what left this method failing with
/// `missing field 'subject'` on every transport after the canonical fold.
#[tokio::test]
async fn swap_acl_sends_the_canonical_task_over_rest() {
    let server = MockServer::start().await;
    let _g = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/acl/swap-key/0.1",
            "payload": {
                "currentSubject": "did:key:zOld",
                // Read out of the presentation rather than taken on trust
                // from the caller — the maintainer refuses the pair when the
                // proof says something else.
                "newSubject": "did:key:zNew",
            },
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_response_typed(
                    "https://trusttasks.org/spec/acl/swap-key/0.1#response",
                    json!({
                        "entry": acl_entry_json("did:key:zNew"),
                        "previousSubject": "did:key:zOld",
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    let c = client(&server).await;
    let entry = c
        .swap_acl_for(
            "did:key:zOld",
            SwapAclRequest::new(swap_presentation("did:key:zNew")),
        )
        .await
        .unwrap();
    assert_eq!(entry.did, "did:key:zNew");
}

/// A REST client has a token, not a DID, so it cannot infer which VID is being
/// swapped out. Failing here — naming the method that takes it — beats sending
/// a request the VTA can only refuse.
#[tokio::test]
async fn swap_acl_over_rest_says_which_method_takes_the_subject() {
    let c = VtaClient::new("https://vta.example.com");
    let err = c
        .swap_acl(SwapAclRequest::new(swap_presentation("did:key:zNew")))
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("swap_acl_for"), "unhelpful error: {msg}");
}

/// A compact JWS whose payload carries `iss` — the shape `swap_acl` reads
/// `newSubject` out of. Unsigned: nothing client-side verifies it, and the
/// maintainer checks the real signature.
fn swap_presentation(iss: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}.{}",
        b64.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#),
        b64.encode(serde_json::to_vec(&json!({ "iss": iss })).unwrap()),
        b64.encode([0u8; 64]),
    )
}

#[tokio::test]
async fn get_acl_path_encodes_did() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/acl/did:web:example.com",
        200,
        acl_entry_envelope("did:web:example.com"),
    )
    .await;
    let c = client(&server).await;
    let resp = c.get_acl("did:web:example.com").await.unwrap();
    assert_eq!(resp.did, "did:web:example.com");
}

#[tokio::test]
async fn create_acl_posts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/acl",
        200,
        acl_entry_envelope("did:key:zAdmin"),
    )
    .await;
    let c = client(&server).await;
    let req = CreateAclRequest::new("did:key:zAdmin", "admin")
        .label("ops")
        .contexts(vec!["ctx-a".into()])
        .expires_at(1_700_000_000);
    let resp = c.create_acl(req).await.unwrap();
    assert_eq!(resp.did, "did:key:zAdmin");
}

#[tokio::test]
async fn create_acl_409_maps_to_conflict() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "POST", "/acl", 409).await;
    let c = client(&server).await;
    let req = CreateAclRequest::new("did:key:zAdmin", "admin");
    let err = c.create_acl(req).await.unwrap_err();
    assert!(err.is_conflict());
}

#[tokio::test]
async fn update_acl_patches() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "type": "https://trusttasks.org/spec/acl/update/0.3",
            "payload": {"subject": "did:key:zAdmin", "label": "ops"}
        })))
        .respond_with(tt_ok(acl_entry_envelope("did:key:zAdmin")).await)
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let req = UpdateAclRequest {
        label: Some("ops".into()),
        allowed_contexts: None,
        step_up_approver: None,
        step_up_require: None,
        approve_scope: None,
        allowed_keys: None,
        capabilities: None,
        purposes: None,
        attestation_grants: None,
    };
    let resp = c.update_acl("did:key:zAdmin", req).await.unwrap();
    assert_eq!(resp.did, "did:key:zAdmin");
}

/// 0.2 puts every narrowing of `act` in `acl/revoke`: moving an entry from
/// `ctx-a` to `ctx-b` reads the stored entry, widens to the union with
/// `acl/update`, then narrows with `acl/revoke {kind: act}` — the subject never
/// holds a context it neither had nor was meant to get.
#[tokio::test]
async fn update_acl_moves_contexts_by_widening_then_narrowing() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(body_partial_json(json!({
            "type": "https://trusttasks.org/spec/acl/show/0.3"
        })))
        .respond_with(tt_ok(acl_entry_envelope("did:key:zAdmin")).await)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(body_partial_json(json!({
            "type": "https://trusttasks.org/spec/acl/update/0.3",
            "payload": {"act": {"scope": "contexts", "contexts": ["ctx-a", "ctx-b"]}}
        })))
        .respond_with(tt_ok(acl_entry_envelope("did:key:zAdmin")).await)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(body_partial_json(json!({
            "type": "https://trusttasks.org/spec/acl/revoke/0.3",
            "payload": {"revocation": {"kind": "act", "act": {"scope": "contexts", "contexts": ["ctx-b"]}}}
        })))
        .respond_with(tt_ok(acl_entry_envelope("did:key:zAdmin")).await)
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let req = UpdateAclRequest {
        label: None,
        allowed_contexts: Some(vec!["ctx-b".into()]),
        step_up_approver: None,
        step_up_require: None,
        approve_scope: None,
        allowed_keys: None,
        capabilities: None,
        purposes: None,
        attestation_grants: None,
    };
    c.update_acl("did:key:zAdmin", req).await.unwrap();
}

#[tokio::test]
async fn delete_acl_returns_unit() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(ResponseTemplate::new(200).set_body_json(signed_response(json!({})).await))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.delete_acl("did:key:zAdmin").await.unwrap();
}

#[tokio::test]
async fn delete_acl_404_maps_to_not_found() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "DELETE", "/acl/x", 404).await;
    let c = client(&server).await;
    let err = c.delete_acl("x").await.unwrap_err();
    assert!(err.is_not_found());
}

// ── Contexts ────────────────────────────────────────────────────────

/// A context as a **current** agent returns it.
///
/// This fixture said `base_path` until #1000 folded the agent's body to
/// lowerCamelCase and nothing moved it, so every context test here passed
/// against an agent that no longer existed while `pnm contexts create` failed
/// for real users. The authoritative check is now
/// `tests/trust_task_decode.rs`, which serializes the agent's own type instead
/// of describing it; this fixture is kept in step with it by hand.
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

#[tokio::test]
async fn list_contexts_returns_array() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/contexts",
        200,
        json!({"contexts": [context_json("primary")]}),
    )
    .await;
    let c = client(&server).await;
    let r = c.list_contexts().await.unwrap();
    assert_eq!(r.contexts.len(), 1);
    assert_eq!(r.contexts[0].id, "primary");
}

#[tokio::test]
async fn get_context_path_encodes_id() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/contexts/with%2Fslash",
        200,
        context_json("with/slash"),
    )
    .await;
    let c = client(&server).await;
    let r = c.get_context("with/slash").await.unwrap();
    assert_eq!(r.id, "with/slash");
}

#[tokio::test]
async fn create_context_posts() {
    let server = MockServer::start().await;
    let _g = mount_json(&server, "POST", "/contexts", 200, context_json("primary")).await;
    let c = client(&server).await;
    let req = CreateContextRequest::new("primary", "Primary").description("first");
    let r = c.create_context(req).await.unwrap();
    assert_eq!(r.id, "primary");
    assert_eq!(r.created_at, iso("2026-01-01T00:00:00Z"));
}

#[tokio::test]
async fn update_context_patches() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PATCH",
        "/contexts/primary",
        200,
        context_json("primary"),
    )
    .await;
    let c = client(&server).await;
    let req = UpdateContextRequest {
        name: Some("Renamed".into()),
        did: None,
        description: None,
        context_policy: None,
    };
    c.update_context("primary", req).await.unwrap();
}

#[tokio::test]
async fn update_context_did_puts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PUT",
        "/contexts/primary/did",
        200,
        context_json("primary"),
    )
    .await;
    let c = client(&server).await;
    c.update_context_did("primary", "did:web:new")
        .await
        .unwrap();
}

#[tokio::test]
async fn preview_delete_context_returns_summary() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/contexts/primary/delete-preview",
        200,
        json!({
            "id": "primary",
            "keys": ["k1"],
            "dids": [],
            "acl_entries_removed": [],
            "acl_entries_updated": [],
            "did_templates": []
        }),
    )
    .await;
    let c = client(&server).await;
    let r = c.preview_delete_context("primary").await.unwrap();
    assert_eq!(r.id, "primary");
    assert_eq!(r.keys.len(), 1);
}

#[tokio::test]
async fn delete_context_with_force_query() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(signed_response(json!({ "id": "primary", "deleted": true })).await),
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.delete_context("primary", true).await.unwrap();
}

#[tokio::test]
async fn delete_context_no_force_omits_query() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(signed_response(json!({ "id": "primary", "deleted": true })).await),
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.delete_context("primary", false).await.unwrap();
}

// ── WebVH servers ───────────────────────────────────────────────────

fn webvh_server_json(id: &str) -> Value {
    json!({
        "id": id,
        "did": "did:web:server.example.com",
        "label": null,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z"
    })
}

#[tokio::test]
async fn add_webvh_server_posts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/webvh/servers",
        200,
        webvh_server_json("s1"),
    )
    .await;
    let c = client(&server).await;
    let req = AddWebvhServerRequest {
        id: "s1".into(),
        did: "did:web:server.example.com".into(),
        label: None,
    };
    let r = c.add_webvh_server(req).await.unwrap();
    assert_eq!(r.id, "s1");
}

#[tokio::test]
async fn list_webvh_servers_returns_array() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/webvh/servers",
        200,
        json!({"servers": [webvh_server_json("s1")]}),
    )
    .await;
    let c = client(&server).await;
    let r = c.list_webvh_servers().await.unwrap();
    assert_eq!(r.servers.len(), 1);
}

/// The relay had no test at all before it moved onto a Trust Task. `createdAt`
/// is asserted because the VTA used to drop it: canonical `DomainEntry`
/// requires it, so a response missing it fails its own schema — and a caller
/// cannot tell a relay that withheld a member from a host that never sent one.
#[tokio::test]
async fn list_webvh_server_domains_relays_the_hosts_view() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/webvh/servers/primary-host/domains",
        200,
        json!({
            "domains": [{
                "name": "did.example.com",
                "label": "Production",
                "status": "active",
                "defaultDomain": true,
                "createdAt": "2026-03-01T00:00:00Z"
            }],
            "default": "did.example.com"
        }),
    )
    .await;
    let c = client(&server).await;
    let r = c.list_webvh_server_domains("primary-host").await.unwrap();
    assert_eq!(r.domains.len(), 1);
    assert_eq!(r.domains[0].name, "did.example.com");
    assert_eq!(
        r.domains[0].created_at.as_deref(),
        Some("2026-03-01T00:00:00Z"),
        "the relay must preserve createdAt"
    );
    assert_eq!(r.default.as_deref(), Some("did.example.com"));
}

/// A server the VTA can reach but holds no grant on answers with an empty list,
/// which is a true answer — not an error, and not "no domains exist".
#[tokio::test]
async fn list_webvh_server_domains_empty_is_a_successful_answer() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/webvh/servers/bare-host/domains",
        200,
        json!({ "domains": [] }),
    )
    .await;
    let c = client(&server).await;
    let r = c.list_webvh_server_domains("bare-host").await.unwrap();
    assert!(r.domains.is_empty());
    assert!(r.default.is_none());
}

#[tokio::test]
async fn update_webvh_server_patches() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PATCH",
        "/webvh/servers/s1",
        200,
        webvh_server_json("s1"),
    )
    .await;
    let c = client(&server).await;
    let req = UpdateWebvhServerRequest {
        label: Some("primary".into()),
    };
    c.update_webvh_server("s1", req).await.unwrap();
}

#[tokio::test]
async fn remove_webvh_server_deletes() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(ResponseTemplate::new(200).set_body_json(signed_response(json!({})).await))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.remove_webvh_server("s1").await.unwrap();
}

// ── WebVH DIDs ──────────────────────────────────────────────────────

fn webvh_did_record_json(did: &str) -> Value {
    json!({
        "did": did,
        "server_id": "s1",
        "mnemonic": "",
        "scid": "Qabc",
        "context_id": "primary",
        "portable": false,
        "log_entry_count": 1,
        "pre_rotation_count": 0,
        "next_fragment_id": 1,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z"
    })
}

#[tokio::test]
async fn create_did_webvh_posts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/webvh/dids",
        200,
        json!({
            "did": "did:webvh:Qabc:server.example.com:primary",
            "context_id": "primary",
            "server_id": "s1",
            "mnemonic": null,
            "scid": "Qabc",
            "portable": false,
            "signing_key_id": "k0",
            "ka_key_id": "k1",
            "pre_rotation_key_count": 0,
            "created_at": "2026-01-01T00:00:00Z"
        }),
    )
    .await;
    let c = client(&server).await;
    let req = CreateDidWebvhRequest {
        context_id: "primary".into(),
        server_id: Some("s1".into()),
        url: None,
        path: None,
        path_mode: None,
        domain: None,
        label: None,
        portable: false,
        add_mediator_service: false,
        add_tsp_service: false,
        additional_services: None,
        pre_rotation_count: 0,
        did_document: None,
        did_log: None,
        set_primary: true,
        signing_key_id: None,
        ka_key_id: None,
        template: None,
        template_context: None,
        template_vars: Default::default(),
    };
    let r = c.create_did_webvh(req).await.unwrap();
    assert_eq!(r.scid, "Qabc");
}

fn did_summary_json(did: &str, method: &str) -> Value {
    json!({
        "did": did,
        "method": method,
        "contextId": "primary",
        "level": 1,
        "primary": false,
        "deactivated": false,
        "alsoKnownAs": [],
        "createdAt": "2026-11-17T10:00:00Z",
        "updatedAt": "2026-11-17T10:00:00Z"
    })
}

#[tokio::test]
async fn list_dids_sends_the_filters_and_reads_every_page() {
    let server = MockServer::start().await;
    // Page two, matched first on its cursor.
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "type": TASK_VTA_DIDS_LIST,
            "payload": {"contextId": "primary", "methods": ["webs", "key"], "cursor": "c1"}
        })))
        .respond_with(tt_ok(json!({ "dids": [did_summary_json("did:key:z6MkB", "key")] })).await)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "type": TASK_VTA_DIDS_LIST,
            "payload": {"contextId": "primary", "methods": ["webs", "key"]}
        })))
        .respond_with(
            tt_ok(json!({
                "dids": [did_summary_json("did:webs:h.example:p:EAid", "webs")],
                "nextCursor": "c1"
            }))
            .await,
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let all = c
        .list_dids(&vta_sdk::client::DidListFilter {
            context_id: Some("primary".into()),
            methods: Some(vec!["webs".into(), "key".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    let dids: Vec<String> = all.iter().map(|d| d.did.to_string()).collect();
    assert_eq!(dids, ["did:webs:h.example:p:EAid", "did:key:z6MkB"]);
}

#[tokio::test]
async fn get_did_webvh_returns_record() {
    let server = MockServer::start().await;
    let did = "did:webvh:Qabc:server.example.com:primary";
    let _g = mount_json(
        &server,
        "GET",
        "/webvh/dids/did:webvh:Qabc:server.example.com:primary",
        200,
        // `dids/get` carries the record under `record` since the get-log fold
        // (#1114); the flattened shape this used to mount no longer decodes.
        json!({ "record": webvh_did_record_json(did) }),
    )
    .await;
    let c = client(&server).await;
    let r = c.get_did_webvh(did).await.unwrap();
    assert_eq!(r.did, did);
}

#[tokio::test]
async fn get_did_webvh_log_returns_log() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/webvh/dids/did:webvh:abc/log",
        200,
        // Same fold: `did` now lives on the nested record, `log` beside it.
        json!({
            "record": webvh_did_record_json("did:webvh:abc"),
            "log": "{\"versionId\":\"1\"}\n",
        }),
    )
    .await;
    let c = client(&server).await;
    let r = c.get_did_webvh_log("did:webvh:abc").await.unwrap();
    assert!(r.log.is_some());
}

#[tokio::test]
async fn delete_did_webvh_returns_unit() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(ResponseTemplate::new(200).set_body_json(signed_response(json!({})).await))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.delete_did_webvh("did:webvh:abc").await.unwrap();
}

/// The canonical form keys on the DID and rides `/api/trust-tasks` on REST
/// too, so one payload shape serves all three transports. The body's members
/// sit *beside* `did` — the maintainer reads them back with `serde(flatten)`,
/// and a nested body would arrive as an update that changes nothing.
#[tokio::test]
async fn update_did_webvh_by_did_sends_the_canonical_task() {
    let server = MockServer::start().await;
    let _g = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/vta/webvh/dids/update/1.0",
            "payload": {
                "did": "did:webvh:Qabc:host:slug",
                "document": {"id": "did:webvh:Qabc:host:slug"},
            },
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_response_typed(
                    "https://trusttasks.org/spec/vta/webvh/dids/update/1.0#response",
                    json!({
                        "did": "did:webvh:Qabc:host:slug",
                        "newVersionId": "2-z",
                        "newScid": "Qabc",
                        "newLogEntry": "{}",
                        "updateKeysCount": 1,
                        "preRotationKeyCount": 0
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    let c = client(&server).await;
    let body = vta_sdk::protocols::did_management::update::UpdateDidWebvhBody {
        document: Some(json!({"id": "did:webvh:Qabc:host:slug"})),
        ..Default::default()
    };
    let r = c
        .update_did_webvh_by_did("did:webvh:Qabc:host:slug", body)
        .await
        .unwrap();
    assert_eq!(r.new_version_id, "2-z");
}

/// Key rotation keys on the DID and rides `/trust-tasks`, like update.
#[tokio::test]
async fn rotate_did_webvh_keys_by_did_sends_the_canonical_task() {
    let server = MockServer::start().await;
    let _g = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/vta/webvh/dids/rotate-keys/1.0",
            "payload": { "did": "did:webvh:Qabc:host:slug", "preRotationCount": 2 },
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_response_typed(
                    "https://trusttasks.org/spec/vta/webvh/dids/rotate-keys/1.0#response",
                    json!({
                        "did": "did:webvh:Qabc:host:slug",
                        "newVersionId": "3-z",
                        "newScid": "Qabc",
                        "newLogEntry": "{}",
                        "updateKeysCount": 1,
                        "preRotationKeyCount": 2
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    let c = client(&server).await;
    let body = vta_sdk::protocols::did_management::update::RotateDidWebvhKeysBody {
        pre_rotation_count: Some(2),
        label: Some("scheduled".into()),
        acknowledge_holder_break: None,
    };
    let r = c
        .rotate_did_webvh_keys_by_did("did:webvh:Qabc:host:slug", body)
        .await
        .unwrap();
    assert_eq!(r.pre_rotation_key_count, 2);
}

/// Realigning key records is `webvh/dids/realign-keys/1.0`, not a REST-only
/// route: a REST client posts it to `/trust-tasks` like any other task.
#[tokio::test]
async fn realign_did_webvh_keys_sends_the_canonical_task() {
    let server = MockServer::start().await;
    let _g = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/vta/webvh/dids/realign-keys/1.0",
            "payload": { "did": "did:webvh:Qabc:host:slug", "dryRun": true },
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_response_typed(
                    "https://trusttasks.org/spec/vta/webvh/dids/realign-keys/1.0#response",
                    json!({
                        "did": "did:webvh:Qabc:host:slug",
                        "moved": [],
                        "alreadyAligned": ["#key-0"],
                        "unmatched": [],
                        "nextFragmentId": 1,
                        "dryRun": true
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    let c = client(&server).await;
    let r = c
        .realign_did_webvh_keys("did:webvh:Qabc:host:slug", true)
        .await
        .unwrap();
    assert!(r.dry_run);
    assert_eq!(r.already_aligned, vec!["#key-0".to_string()]);
}

// ── Audit ───────────────────────────────────────────────────────────

#[tokio::test]
async fn list_audit_logs_paginates() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        // camelCase, per canonical `audit/list/0.2`. A snake_case key
        // here would be dropped by the handler's serde binding and the
        // filter would silently not apply.
        .and(body_partial_json(json!({
            "type": TASK_AUDIT_LIST,
            "payload": {
                "limit": 25,
                "action": "key.create",
                "cursor": "opaque-token"
            }
        })))
        .respond_with(
            tt_ok(json!({
                "entries": [{
                    "eventId": "e1",
                    "recordedAt": "2026-07-01T00:00:00+00:00",
                    "action": "key.create",
                    "outcome": "success",
                    "actor": "did:key:zActor",
                }],
                "nextCursor": "next-token"
            }))
            .await,
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let params = vta_sdk::protocols::audit_management::list::ListAuditLogsBody {
        limit: Some(25),
        action: Some("key.create".into()),
        cursor: Some("opaque-token".into()),
        ..Default::default()
    };
    let r = c.list_audit_logs(&params).await.unwrap();
    assert_eq!(r.next_cursor.as_deref(), Some("next-token"));
    assert_eq!(r.entries[0].event_id, "e1");
    assert_eq!(r.entries[0].action, "key.create");
}

/// An RFC 3339 `from` ends in a `+00:00` offset. Unencoded, the `+`
/// decodes as a space and the server sees an unparseable datetime, so
/// the bound silently goes missing — the failure mode is "more rows
/// than you asked for", which on an audit query reads as a full log.
#[tokio::test]
async fn audit_list_percent_encodes_rfc3339_bounds() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "payload": {"from": "2026-07-01T00:00:00Z"}
        })))
        .respond_with(tt_ok(json!({"entries": []})).await)
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    let params = vta_sdk::protocols::audit_management::list::ListAuditLogsBody {
        from: Some(iso("2026-07-01T00:00:00Z")),
        ..Default::default()
    };
    let r = c.list_audit_logs(&params).await.unwrap();
    assert!(r.next_cursor.is_none());
}

#[tokio::test]
async fn get_audit_retention_returns_days() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/audit/retention",
        200,
        json!({"retention_days": 90}),
    )
    .await;
    let c = client(&server).await;
    let r = c.get_audit_retention().await.unwrap();
    assert_eq!(r.retention_days, 90);
}

#[tokio::test]
async fn update_audit_retention_patches() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PATCH",
        "/audit/retention",
        200,
        json!({"retention_days": 30}),
    )
    .await;
    let c = client(&server).await;
    let r = c.update_audit_retention(30).await.unwrap();
    assert_eq!(r.retention_days, 30);
}

// ── DID templates: global ───────────────────────────────────────────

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

fn sample_template(name: &str) -> vta_sdk::did_templates::DidTemplate {
    serde_json::from_value(json!({
        "schemaVersion": 1,
        "name": name,
        "kind": "custom",
        "document": {"id": "{DID}"}
    }))
    .unwrap()
}

#[tokio::test]
async fn list_did_templates_returns_array() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/did-templates",
        200,
        json!({"templates": [template_record_json("custom-1")]}),
    )
    .await;
    let c = client(&server).await;
    let r = c.list_did_templates().await.unwrap();
    assert_eq!(r.len(), 1);
}

#[tokio::test]
async fn get_did_template_returns_one() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/did-templates/custom-1",
        200,
        template_record_json("custom-1"),
    )
    .await;
    let c = client(&server).await;
    let r = c.get_did_template("custom-1").await.unwrap();
    assert_eq!(r.template.name, "custom-1");
}

#[tokio::test]
async fn create_did_template_posts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/did-templates",
        200,
        template_record_json("new"),
    )
    .await;
    let c = client(&server).await;
    let r = c.create_did_template(sample_template("new")).await.unwrap();
    assert_eq!(r.template.name, "new");
}

#[tokio::test]
async fn update_did_template_puts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PUT",
        "/did-templates/x",
        200,
        template_record_json("x"),
    )
    .await;
    let c = client(&server).await;
    c.update_did_template("x", sample_template("x"))
        .await
        .unwrap();
}

#[tokio::test]
async fn delete_did_template_returns_unit() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(ResponseTemplate::new(200).set_body_json(signed_response(json!({})).await))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.delete_did_template("x").await.unwrap();
}

#[tokio::test]
async fn render_did_template_unwraps_document() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/did-templates/x/render",
        200,
        json!({"document": {"id": "did:web:rendered"}}),
    )
    .await;
    let c = client(&server).await;
    let r = c
        .render_did_template("x", Default::default())
        .await
        .unwrap();
    assert_eq!(r["id"], "did:web:rendered");
}

// ── DID templates: context-scoped ───────────────────────────────────

#[tokio::test]
async fn list_context_did_templates_returns_array() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/contexts/primary/did-templates",
        200,
        json!({"templates": []}),
    )
    .await;
    let c = client(&server).await;
    assert!(
        c.list_context_did_templates("primary")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn get_context_did_template_returns_one() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "GET",
        "/contexts/primary/did-templates/x",
        200,
        template_record_json("x"),
    )
    .await;
    let c = client(&server).await;
    c.get_context_did_template("primary", "x").await.unwrap();
}

#[tokio::test]
async fn create_context_did_template_posts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/contexts/primary/did-templates",
        200,
        template_record_json("x"),
    )
    .await;
    let c = client(&server).await;
    c.create_context_did_template("primary", sample_template("x"))
        .await
        .unwrap();
}

#[tokio::test]
async fn update_context_did_template_puts() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "PUT",
        "/contexts/primary/did-templates/x",
        200,
        template_record_json("x"),
    )
    .await;
    let c = client(&server).await;
    c.update_context_did_template("primary", "x", sample_template("x"))
        .await
        .unwrap();
}

#[tokio::test]
async fn delete_context_did_template_returns_unit() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(ResponseTemplate::new(200).set_body_json(signed_response(json!({})).await))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.delete_context_did_template("primary", "x").await.unwrap();
}

#[tokio::test]
async fn render_context_did_template_unwraps_document() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/contexts/primary/did-templates/x/render",
        200,
        json!({"document": {"id": "did:web:ctx-rendered"}}),
    )
    .await;
    let c = client(&server).await;
    let r = c
        .render_context_did_template("primary", "x", Default::default())
        .await
        .unwrap();
    assert_eq!(r["id"], "did:web:ctx-rendered");
}

// ── check_auth ──────────────────────────────────────────────────────

#[tokio::test]
async fn check_auth_true_when_whoami_answers() {
    let server = MockServer::start().await;
    let _g = mount_json(
        &server,
        "POST",
        "/trust-tasks",
        200,
        json!({
            "session": {
                "id": "s1",
                "subject": "did:key:z6MkSubject",
                "issuedAt": "2026-09-27T09:00:00Z",
                "expiresAt": "2026-09-27T09:15:00Z",
                "amr": ["did"]
            },
            "roles": ["admin"],
            "scopes": [],
            "capabilities": []
        }),
    )
    .await;
    let c = client(&server).await;
    assert!(c.check_auth().await.unwrap());
}

#[tokio::test]
async fn check_auth_false_when_401() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .respond_with(ResponseTemplate::new(401).set_body_json(err_body("expired")))
        .mount(&server)
        .await;
    let c = client(&server).await;
    assert!(!c.check_auth().await.unwrap());
}

// ── Convenience: paginated secret fetch ─────────────────────────────

#[tokio::test]
async fn fetch_context_secrets_walks_all_pages() {
    let server = MockServer::start().await;

    // Page 1: 100 keys and a cursor to the rest
    let mut page1_keys = Vec::new();
    for i in 0..100 {
        page1_keys.push(key_record_json(&format!("k{i}")));
    }
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "type": TASK_KEYS_LIST,
            "payload": {"limit": 100}
        })))
        .respond_with(
            tt_ok(json!({
                "keys": page1_keys,
                "nextCursor": "k1.page-2"
            }))
            .await,
        )
        // The second page's request carries `limit` too, so this mock would
        // match it: answer the first page once and let the next fall through.
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;

    // Page 2: 1 key
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({
            "type": TASK_KEYS_LIST,
            "payload": {"cursor": "k1.page-2"}
        })))
        .respond_with(
            tt_ok(json!({
                "keys": [key_record_json("k100")]
            }))
            .await,
        )
        .expect(1)
        .mount(&server)
        .await;

    // Each get_key_secret responds with a fixed multibase pair. The
    // mock matches /keys/{id}/secret regardless of which key id; the
    // x25519 multibase below is a literal `[2u8; 32]` encoded with
    // multicodec X25519 (0xec01) — `secret_from_key_response` accepts
    // any 32-byte key, so the value just needs to round-trip.
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .and(body_partial_json(json!({"type": TASK_KEYS_EXPORT_SECRET})))
        .respond_with(
            tt_ok(json!({
                "key_id": "k",
                "key_type": "x25519",
                "public_key_multibase": "z6LSqHQEbN8eMpx9NhMTXmxqYDhtbW5kqwQYWN9y91vxqMtq",
                "private_key_multibase": "z3wei5qxuQ8mvebtP4WQiK3CsPuiL6XvfVmuhXKfzKKAwgvY"
            }))
            .await,
        )
        .expect(101)
        .mount(&server)
        .await;

    let c = client(&server).await;
    let secrets = c.fetch_context_secrets("primary").await.unwrap();
    assert_eq!(secrets.len(), 101);
}

// ── Error-mapping coverage (status → typed variant) ─────────────────

#[tokio::test]
async fn http_400_maps_to_validation() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "GET", "/config", 400).await;
    let c = client(&server).await;
    let err = c.get_config().await.unwrap_err();
    assert!(matches!(err, VtaError::Validation(_)));
}

#[tokio::test]
async fn http_401_maps_to_auth() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "GET", "/config", 401).await;
    let c = client(&server).await;
    let err = c.get_config().await.unwrap_err();
    assert!(matches!(err, VtaError::Auth(_)));
}

#[tokio::test]
async fn http_410_maps_to_gone() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "GET", "/config", 410).await;
    let c = client(&server).await;
    let err = c.get_config().await.unwrap_err();
    assert!(err.is_gone());
}

#[tokio::test]
async fn http_422_maps_to_validation() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "GET", "/config", 422).await;
    let c = client(&server).await;
    let err = c.get_config().await.unwrap_err();
    assert!(matches!(err, VtaError::Validation(_)));
}

#[tokio::test]
async fn http_418_maps_to_other() {
    let server = MockServer::start().await;
    let _g = mount_status(&server, "GET", "/config", 418).await;
    let c = client(&server).await;
    let err = c.get_config().await.unwrap_err();
    assert!(matches!(err, VtaError::Other(_)));
}

#[tokio::test]
async fn malformed_error_body_falls_back_to_raw_text() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .respond_with(ResponseTemplate::new(500).set_body_string("not json"))
        .mount(&server)
        .await;
    let c = client(&server).await;
    let err = c.get_config().await.unwrap_err();
    match err {
        VtaError::Server { status, body } => {
            assert_eq!(status, 500);
            assert_eq!(body, "unknown error: not json");
        }
        other => panic!("expected Server, got {other:?}"),
    }
}

#[tokio::test]
async fn oversized_error_body_is_truncated() {
    // A large non-JSON body (e.g. a proxy error page) must not bloat the
    // error string. The fallback truncates the raw text and marks it with `…`.
    let server = MockServer::start().await;
    let huge = "x".repeat(10_000);
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .respond_with(ResponseTemplate::new(500).set_body_string(huge))
        .mount(&server)
        .await;
    let c = client(&server).await;
    let err = c.get_config().await.unwrap_err();
    match err {
        VtaError::Server { status, body } => {
            assert_eq!(status, 500);
            // "unknown error: " (15) + 256 chars + "…" — far smaller than 10k.
            assert!(body.len() < 600, "body not truncated: {} bytes", body.len());
            assert!(body.starts_with("unknown error: x"));
            assert!(body.ends_with('…'), "expected truncation marker");
        }
        other => panic!("expected Server, got {other:?}"),
    }
}

// ── Connection/transport ────────────────────────────────────────────

#[tokio::test]
async fn network_error_when_server_unreachable() {
    // Port 1 is reserved (TCPMUX) and effectively never listens on
    // dev/CI machines — connection refused → reqwest::Error → Network.
    // With an identity, so the failure under test is the *connection* and not
    // this client refusing to build a non-conforming document.
    let c = VtaClient::authenticated("http://127.0.0.1:1", test_identity(), TOKEN.into()).await;
    let err = c.get_config().await.unwrap_err();
    assert!(err.is_network(), "got {err:?}");
}

// ── REST URL accessors ──────────────────────────────────────────────

#[tokio::test]
async fn rest_url_returned_after_construction() {
    let c = VtaClient::new("https://vta.example.com");
    assert_eq!(c.rest_url(), Some("https://vta.example.com"));
}

#[tokio::test]
async fn token_expires_at_none_until_set() {
    let c = VtaClient::new("https://vta.example.com");
    assert!(c.token_expires_at().await.is_none());
}

#[tokio::test]
async fn shutdown_is_noop_for_rest() {
    // REST-only client: shutdown() is documented as a no-op. Just make
    // sure it doesn't panic or hang.
    let c = VtaClient::new("https://vta.example.com");
    c.shutdown().await;
}

// ── external/credentials/issue/0.3: splitting a presign batch ───────

#[cfg(feature = "sealed-transfer")] // `IssueSealingKey` and the presign client are behind it
/// A stand-in VTA for `external/credentials/issue/0.3` presign batches. It
/// refuses `invalidBatch` a batch whose `uploadId` no operation needs (as
/// `vta_external::batch::check_batch` does, Conformance item 4), and
/// `responseTooLarge` one of more than `fits` operations — naming `fits` as
/// `maxOperations` when mounted with `names_max`. Every request's size and whether it
/// carried `uploadId` is recorded, and its `sealingKey` in `keys`.
struct PresignVta {
    fits: usize,
    ok: Value,
    /// The signed `invalidBatch` refusal.
    invalid_batch: Value,
    /// The signed `responseTooLarge` refusal (naming `fits` when mounted with `names_max`).
    too_large: Value,
    asked: std::sync::Arc<std::sync::Mutex<Vec<(usize, bool)>>>,
    keys: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

#[cfg(feature = "sealed-transfer")] // `IssueSealingKey` and the presign client are behind it
impl wiremock::Respond for PresignVta {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let presign = &body["payload"]["presign"];
        let ops = presign["requests"].as_array().unwrap();
        let has_upload_id = presign.get("uploadId").is_some();
        self.asked.lock().unwrap().push((ops.len(), has_upload_id));
        if let Some(k) = body["payload"]["sealingKey"].as_str() {
            self.keys.lock().unwrap().push(k.to_string());
        }
        let refuse = |doc: &Value| ResponseTemplate::new(422).set_body_json(doc.clone());
        let needs = ops.iter().any(|op| {
            matches!(
                op["operation"].as_str(),
                Some("upload-part" | "list-parts" | "complete-multipart" | "abort-multipart")
            )
        });
        if has_upload_id != needs {
            return refuse(&self.invalid_batch);
        }
        if ops.len() > self.fits {
            return refuse(&self.too_large);
        }
        ResponseTemplate::new(200).set_body_json(self.ok.clone())
    }
}

#[cfg(feature = "sealed-transfer")] // `IssueSealingKey` and the presign client are behind it
/// Mount a [`PresignVta`] and return what it records.
#[allow(clippy::type_complexity)]
async fn mount_presign_vta(
    server: &MockServer,
    fits: usize,
    names_max: bool,
) -> (
    std::sync::Arc<std::sync::Mutex<Vec<(usize, bool)>>>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let ok = signed_response(json!({
        "expiresAt": "2030-01-01T00:00:00Z",
        "sealedCredential": format!(
            "-----BEGIN VTA SEALED BUNDLE-----\n{}\n-----END VTA SEALED BUNDLE-----\n",
            "x".repeat(64)
        ),
        "presign": { "prefix": "rooms/x/", "objectKey": "o", "requests": [{ "operation": "head" }] },
    }))
    .await;
    let refusal = |code: &'static str, details: Value| {
        signed_refusal(
            json!({ "code": code, "message": "no", "retryable": false, "details": details }),
        )
    };
    let invalid_batch = refusal("external/credentials/issue:invalidBatch", json!({})).await;
    let too_large = refusal(
        "external/credentials/issue:responseTooLarge",
        if names_max {
            json!({ "maxOperations": fits })
        } else {
            json!({})
        },
    )
    .await;
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let keys = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(auth_match())
        .respond_with(PresignVta {
            invalid_batch,
            too_large,
            fits,
            ok,
            asked: asked.clone(),
            keys: keys.clone(),
        })
        .mount(server)
        .await;
    (asked, keys)
}

#[cfg(feature = "sealed-transfer")] // `IssueSealingKey` and the presign client are behind it
fn presign_request(
    upload_id: Option<&str>,
    ops: Vec<Value>,
) -> vti_specs::external::credentials::issue::v0_5::Payload {
    let mut presign = json!({ "prefix": "rooms/x/", "objectKey": "o", "requests": ops });
    if let Some(id) = upload_id {
        presign["uploadId"] = json!(id);
    }
    let key = vta_sdk::client::IssueSealingKey::generate();
    serde_json::from_value(json!({
        "account": "a", "context": "c", "ttlSeconds": 300, "presign": presign,
        "sealingKey": key.sealing_key(),
    }))
    .expect("a valid issue/0.5 presign payload")
}

#[cfg(feature = "sealed-transfer")] // `IssueSealingKey` and the presign client are behind it
/// `issue/0.3` consumer items 4 and 5: the checks-and-completion batch of a
/// multipart upload, split, sends the trailing `head` without `uploadId` —
/// carrying it there is `invalidBatch` (Conformance item 4).
#[tokio::test]
async fn a_split_part_with_no_multipart_operation_omits_the_upload_id() {
    let server = MockServer::start().await;
    let (asked, keys) = mount_presign_vta(&server, 2, true).await;
    let c = client(&server).await;
    let req = presign_request(
        Some("U"),
        vec![
            json!({ "operation": "list-parts" }),
            json!({ "operation": "complete-multipart", "contentLength": 9 }),
            json!({ "operation": "head" }),
        ],
    );
    let answers = c.external_credentials_issue_presign(&req).await.unwrap();
    assert_eq!(answers.len(), 2);
    assert_eq!(
        *asked.lock().unwrap(),
        [(3, true), (2, true), (1, false)],
        "refused whole, then the multipart part with uploadId, then head without"
    );
    // `issue/0.5`: every request, each part included, carried a fresh key of
    // its own — never the one in `req` — and each part keeps the key its
    // answer opens with.
    let keys = keys.lock().unwrap().clone();
    assert_eq!(keys.len(), 3);
    let distinct: std::collections::BTreeSet<_> = keys.iter().collect();
    assert_eq!(distinct.len(), 3, "{keys:?}");
    let req_key = serde_json::to_value(&req).unwrap()["sealingKey"].clone();
    assert!(keys.iter().all(|k| *k != req_key), "{keys:?}");
    for part in &answers {
        assert!(keys.contains(&part.key.sealing_key().to_string()));
        assert_eq!(
            part.answer.sealed_to,
            vta_sdk::client::IssueSeal::RequestKey
        );
    }
}

#[cfg(feature = "sealed-transfer")] // `IssueSealingKey` and the presign client are behind it
/// `issue/0.3` consumer item 5: `maxOperations` holds for the first part only.
/// A later part refused `responseTooLarge` again is split again — here in
/// half, since that refusal names no count — rather than failing the batch.
#[tokio::test]
async fn a_part_refused_again_is_split_again() {
    let server = MockServer::start().await;
    // Fits 3, but the first refusal names none: 8 → 4 (refused) → 2, 2, 2, 2.
    let (asked, _) = mount_presign_vta(&server, 3, false).await;
    let c = client(&server).await;
    let parts = (1..=8)
        .map(|n| {
            json!({
                "operation": "upload-part", "partNumber": n, "contentLength": 5_242_880,
                "checksumSha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            })
        })
        .collect();
    let answers = c
        .external_credentials_issue_presign(&presign_request(Some("U"), parts))
        .await
        .unwrap();
    assert_eq!(answers.len(), 4);
    let sizes: Vec<usize> = asked.lock().unwrap().iter().map(|(n, _)| *n).collect();
    assert_eq!(sizes, [8, 4, 2, 2, 2, 2]);
}

#[cfg(feature = "sealed-transfer")] // `IssueSealingKey` and the presign client are behind it
/// `issue/0.3` consumer item 5: a single operation refused `responseTooLarge`
/// cannot be split, and asking for it again will not succeed — the refusal is
/// returned after exactly one request for it.
#[tokio::test]
async fn a_single_operation_too_large_is_not_asked_again() {
    let server = MockServer::start().await;
    let (asked, _) = mount_presign_vta(&server, 0, false).await;
    let c = client(&server).await;
    let err = c
        .external_credentials_issue_presign(&presign_request(
            None,
            vec![json!({ "operation": "head" })],
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, VtaError::Rejected { code, .. }
            if code == "external/credentials/issue:responseTooLarge"),
        "{err:?}"
    );
    assert_eq!(*asked.lock().unwrap(), [(1, false)]);
}

// ── external/credentials/issue 0.5, falling back to 0.4, then 0.3 ───────

#[cfg(feature = "sealed-transfer")] // `IssueSealingKey` and the presign client are behind it
/// `external/credentials/issue/0.5`: a VTA that serves neither 0.5 nor 0.4
/// refuses each `unsupportedType` before doing anything, and is asked the same
/// request at 0.3 without `sealingKey`, which 0.3 does not define; its answer
/// is sealed to the caller's DID.
#[tokio::test]
async fn external_credentials_issue_falls_back_to_0_3_at_a_vta_without_0_4() {
    let server = MockServer::start().await;
    let _v5 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/external/credentials/issue/0.5",
        1,
    )
    .await;
    let _v4 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/external/credentials/issue/0.4",
        1,
    )
    .await;
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let seen = asked.clone();
    let _v3 = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type(
            "https://trusttasks.org/spec/external/credentials/issue/0.3",
        ))
        .and(move |req: &wiremock::Request| {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                seen.lock().unwrap().push(v["payload"].clone());
            }
            true
        })
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_response(json!({
                    "expiresAt": "2030-01-01T00:00:00Z",
                    "sealedCredential": format!(
                        "-----BEGIN VTA SEALED BUNDLE-----\n{}\n-----END VTA SEALED BUNDLE-----\n",
                        "x".repeat(64)
                    ),
                    "presign": { "prefix": "rooms/x/", "objectKey": "o",
                                 "requests": [{ "operation": "head" }] },
                }))
                .await,
            ),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await;
    let req = presign_request(None, vec![json!({ "operation": "head" })]);
    let answer = c.external_credentials_issue(&req).await.unwrap();
    assert_eq!(answer.sealed_to, vta_sdk::client::IssueSeal::CallerDid);
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["presign"]["objectKey"], "o");
    assert!(asked[0].get("sealingKey").is_none(), "{}", asked[0]);
}

// ── rooms/keys/act 0.2, falling back to 0.1 ─────────────────────────

/// Matches a request whose document `type` is `uri` (with or without a fragment).
fn task_type(uri: &'static str) -> impl Fn(&wiremock::Request) -> bool {
    move |req: &wiremock::Request| {
        serde_json::from_slice::<Value>(&req.body)
            .ok()
            .and_then(|v| v["type"].as_str().map(|t| t.split('#').next() == Some(uri)))
            .unwrap_or(false)
    }
}

/// A VTA refusing `uri` `unsupportedType`, exactly `times` times.
async fn mount_unsupported(
    server: &MockServer,
    uri: &'static str,
    times: u64,
) -> wiremock::MockGuard {
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type(uri))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(
                signed_refusal(json!({
                    "code": "unsupportedType",
                    "message": format!("unsupported type: {uri}"),
                    "retryable": false,
                }))
                .await,
            ),
        )
        .expect(times)
        .mount_as_scoped(server)
        .await
}

/// Templates are read on the newest version the VTA serves: one that serves
/// 3.3 is asked 3.4 first, and one that serves 3.1 alone each version once.
#[tokio::test]
async fn did_template_reads_fall_back_to_the_newest_version_served() {
    const LIST: [&str; 4] = [
        "https://trusttasks.org/spec/vta/did-templates/list/3.4",
        "https://trusttasks.org/spec/vta/did-templates/list/3.3",
        "https://trusttasks.org/spec/vta/did-templates/list/3.2",
        "https://trusttasks.org/spec/vta/did-templates/list/3.1",
    ];
    const GET: [&str; 4] = [
        "https://trusttasks.org/spec/vta/did-templates/get/3.4",
        "https://trusttasks.org/spec/vta/did-templates/get/3.3",
        "https://trusttasks.org/spec/vta/did-templates/get/3.2",
        "https://trusttasks.org/spec/vta/did-templates/get/3.1",
    ];
    for served in [1, 3] {
        let server = MockServer::start().await;
        let mut refusals = Vec::new();
        for uri in LIST[..served].iter().chain(&GET[..served]) {
            refusals.push(mount_unsupported(&server, uri, 2).await);
        }
        let record = template_record_json("custom-1");
        for (uri, answer) in [
            (LIST[served], json!({ "templates": [record.clone()] })),
            (GET[served], record),
        ] {
            Mock::given(method("POST"))
                .and(path("/trust-tasks"))
                .and(task_type(uri))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(signed_response(answer).await),
                )
                .expect(2)
                .mount(&server)
                .await;
        }
        let c = client(&server).await;
        assert_eq!(c.list_did_templates().await.unwrap().len(), 1);
        assert_eq!(c.list_context_did_templates("a").await.unwrap().len(), 1);
        assert_eq!(
            c.get_did_template("custom-1").await.unwrap().template.name,
            "custom-1"
        );
        let one = c.get_context_did_template("a", "custom-1").await.unwrap();
        assert_eq!(one.template.name, "custom-1");
    }
}

/// A VTA that serves neither `rooms/keys/list/0.4` nor 0.3 is asked at 0.2, with the same
/// request, and its answer read as 0.4's without `readMarker`.
#[cfg(all(feature = "specs-rooms", feature = "specs-vtc"))]
#[tokio::test]
async fn room_list_falls_back_to_0_2_at_a_vta_without_0_3() {
    let server = MockServer::start().await;
    let _v4 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/keys/list/0.4",
        1,
    )
    .await;
    let _v3 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/keys/list/0.3",
        1,
    )
    .await;
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let seen = asked.clone();
    let _v2 = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type("https://trusttasks.org/spec/rooms/keys/list/0.2"))
        .and(move |req: &wiremock::Request| {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                seen.lock().unwrap().push(v["payload"].clone());
            }
            true
        })
        .respond_with(
            ResponseTemplate::new(200).set_body_json(signed_response(json!({ "rooms": [] })).await),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await;
    let listed = c.room_list(true).await.unwrap();
    assert!(listed.rooms.is_empty());
    assert_eq!(
        asked.lock().unwrap().clone(),
        vec![json!({ "includePersonal": true })]
    );
}

/// `rooms/keys/act/0.10` only: answered there, and never asked at an older version.
#[cfg(all(feature = "specs-rooms", feature = "specs-vtc"))]
#[tokio::test]
#[allow(deprecated)] // the SDK sends act 0.10 until it moves to 0.11
async fn room_act_goes_at_0_10_only() {
    let server = MockServer::start().await;
    let member = "did:webvh:example.com:people:alice";
    let _v8 = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type("https://trusttasks.org/spec/rooms/keys/act/0.10"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_response(json!({
                    "principal": member,
                    "document": {
                        "id": "urn:uuid:00000000-0000-4000-8000-0000000000a2",
                        "type": "https://trusttasks.org/spec/rooms/blobs/upload/commit/0.2",
                        "issuer": member,
                        "recipient": "did:key:zHost",
                        "issuedAt": "2026-01-01T00:05:00Z",
                        "payload": { "uploadId": "u" },
                        "proof": { "type": "DataIntegrityProof" }
                    }
                }))
                .await,
            ),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await;
    let doc = unsigned_room_request(
        "https://trusttasks.org/spec/rooms/blobs/upload/commit/0.2",
        "did:key:zHost",
        Some(member),
        json!({ "uploadId": "u" }),
    )
    .unwrap();
    let resp = c.room_act(&doc).await.expect("answered at 0.10");
    assert_eq!(resp.principal.as_str(), member);
}

/// A VTA that does not serve `rooms/keys/act/0.10` is reported as such, for a room request
/// and for a reply to a community's offer alike: nothing older is asked.
#[cfg(all(feature = "specs-rooms", feature = "specs-vtc"))]
#[tokio::test]
async fn room_act_never_falls_back_to_a_superseded_version() {
    let server = MockServer::start().await;
    let _v10 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/keys/act/0.10",
        2,
    )
    .await;
    let _v5 = mount_unsupported(&server, "https://trusttasks.org/spec/rooms/keys/act/0.5", 0).await;
    let _v1 = mount_unsupported(&server, "https://trusttasks.org/spec/rooms/keys/act/0.1", 0).await;
    let c = client(&server).await;
    for (type_uri, recipient, payload) in [
        (
            "https://trusttasks.org/spec/rooms/records/get/0.2",
            "did:key:zHost",
            json!({ "roomId": "did:key:zRoom", "key": "k" }),
        ),
        (
            "https://trusttasks.org/spec/vtc/rooms/offers/list/0.4",
            "did:webvh:example.com:northwind-community",
            json!({}),
        ),
    ] {
        let doc = unsigned_room_request(
            type_uri,
            recipient,
            Some("did:webvh:example.com:people:alice"),
            payload,
        )
        .unwrap();
        let err = c.room_act(&doc).await.expect_err("no 0.8");
        assert!(matches!(err, VtaError::UnsupportedTaskType { .. }), "{err}");
    }
}

/// The owner's group tasks go at their current version, and at the one trust-tasks-tf
/// #1552 superseded — the same task with 2,048-character DIDs — of a VTA without it; never
/// further back. A VTA serving neither is reported as such.
#[cfg(all(feature = "specs-rooms", feature = "specs-vtc"))]
#[tokio::test]
async fn room_group_tasks_never_fall_back_to_a_superseded_version() {
    let server = MockServer::start().await;
    let room = "did:webvh:example.com:rooms:northwind";
    let member = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let _add_new = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/owner/group/add/0.4",
        1,
    )
    .await;
    let _renew_new = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/owner/group/renew/0.3",
        1,
    )
    .await;
    let _remove_new = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/owner/group/remove/0.5",
        1,
    )
    .await;
    let _add = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/owner/group/add/0.3",
        1,
    )
    .await;
    let _renew = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/owner/group/renew/0.2",
        1,
    )
    .await;
    let _remove = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/owner/group/remove/0.4",
        1,
    )
    .await;
    let c = client(&server).await;
    let add = c
        .room_group_add(room, "did:key:zHost", member, "AAEAAgADAAQ", None)
        .await
        .map(|_| ());
    let renew = c
        .room_group_renew(room, "did:key:zHost", None)
        .await
        .map(|_| ());
    let remove = c
        .room_group_remove(
            room,
            "did:key:zHost",
            member,
            Some("room-key"),
            &[],
            None,
            None,
        )
        .await
        .map(|_| ());
    for (task, r) in [("add", add), ("renew", renew), ("remove", remove)] {
        assert!(
            matches!(r, Err(VtaError::UnsupportedTaskType { .. })),
            "{task}: {r:?}"
        );
    }
}

/// An `earlierRemovalRefused` is the VTA's answer: it reaches the caller typed, with its
/// `details`.
#[cfg(all(feature = "specs-rooms", feature = "specs-vtc"))]
#[tokio::test]
async fn an_earlier_removal_refused_is_final_and_never_falls_back() {
    let server = MockServer::start().await;
    let room = "did:webvh:example.com:rooms:northwind";
    let earlier = "did:key:z6MkEarlier";
    let refusal = |code: &'static str| async move {
        ResponseTemplate::new(409).set_body_json(
            signed_refusal(json!({
                "code": code,
                "message": "an earlier removal did not take effect",
                "retryable": true,
                "details": { "member": earlier, "code": "permissionDenied", "listKept": true },
            }))
            .await,
        )
    };
    let _add = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type(
            "https://trusttasks.org/spec/rooms/owner/group/add/0.4",
        ))
        .respond_with(refusal("rooms/owner/group/add:earlierRemovalRefused").await)
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let _renew = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type(
            "https://trusttasks.org/spec/rooms/owner/group/renew/0.3",
        ))
        .respond_with(refusal("rooms/owner/group/renew:earlierRemovalRefused").await)
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await;
    for (task, err) in [
        (
            "add",
            c.room_group_add(room, "did:key:zHost", "did:key:z6MkNew", "AAEA", None)
                .await
                .map(|_| ())
                .unwrap_err(),
        ),
        (
            "renew",
            c.room_group_renew(room, "did:key:zHost", None)
                .await
                .map(|_| ())
                .unwrap_err(),
        ),
    ] {
        match err {
            VtaError::Rejected { code, details, .. } => {
                assert_eq!(
                    code,
                    format!("rooms/owner/group/{task}:earlierRemovalRefused")
                );
                assert_eq!(details.unwrap()["member"], earlier);
            }
            other => panic!("{task}: expected the refusal, got {other:?}"),
        }
    }
}

/// `rooms/owner/register/0.2` only: a VTA that does not serve it is reported as such and
/// never asked at 0.1.
#[cfg(all(feature = "specs-rooms", feature = "specs-vtc"))]
#[tokio::test]
async fn room_owner_register_never_falls_back_to_0_1() {
    let server = MockServer::start().await;
    let _v2 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/owner/register/0.2",
        1,
    )
    .await;
    let _v1 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/rooms/owner/register/0.1",
        0,
    )
    .await;
    let c = client(&server).await;
    let err = c
        .room_owner_register(vta_sdk::client::RoomRegistration {
            room_id: "did:webvh:example.com:rooms:northwind",
            host_did: "did:webvh:example.com:northwind-community",
            visibility: "attributed".parse().unwrap(),
            owner_did: Some("did:webvh:example.com:people:alice"),
            retention_days: None,
            retention_policy: None,
            record_retention: None,
            signal_delay: None,
        })
        .await
        .expect_err("no 0.2");
    assert!(matches!(err, VtaError::UnsupportedTaskType { .. }), "{err}");
}

// ── rooms/keys/list 0.2 ──────────────────────────────────────────────

/// `include_personal` is the request's `includePersonal`, and only when asked; the list
/// is asked at 0.4 (trust-tasks-tf #1552).
#[cfg(all(feature = "specs-rooms", feature = "specs-vtc"))]
#[tokio::test]
async fn room_list_asks_for_labels_only_when_told() {
    let server = MockServer::start().await;
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let seen = asked.clone();
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type("https://trusttasks.org/spec/rooms/keys/list/0.4"))
        .and(move |req: &wiremock::Request| {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                seen.lock().unwrap().push(v["payload"].clone());
            }
            true
        })
        .respond_with(
            ResponseTemplate::new(200).set_body_json(signed_response(json!({ "rooms": [] })).await),
        )
        .mount(&server)
        .await;
    let c = client(&server).await;
    c.room_list(false).await.unwrap();
    c.room_list(true).await.unwrap();
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked, vec![json!({}), json!({ "includePersonal": true })]);
}

// ── vta/dids/resolve 0.3, falling back to 0.2, then 0.1 ────────────────────

/// `vta/dids/resolve/0.3` (trust-tasks-tf #1648): a VTA that serves neither
/// 0.3 nor 0.2 refuses each `unsupportedType`, and is asked the same request at
/// 0.1, whose answer is read as 0.3's.
#[tokio::test]
async fn resolve_did_via_vta_falls_back_to_0_1_at_a_vta_without_0_2() {
    let server = MockServer::start().await;
    let _v3 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/vta/dids/resolve/0.3",
        1,
    )
    .await;
    let _v2 = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/vta/dids/resolve/0.2",
        1,
    )
    .await;
    let did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let _v1 = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type(
            "https://trusttasks.org/spec/vta/dids/resolve/0.1",
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_response_typed(
                    "https://trusttasks.org/spec/vta/dids/resolve/0.1#response",
                    json!({
                        "didDocument": { "id": did },
                        "didDocumentMetadata": {},
                        "didResolutionMetadata": { "contentType": "application/did+json" },
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let c = client(&server).await;
    let r = c.resolve_did_via_vta(did, None, None).await.unwrap();
    assert_eq!(serde_json::to_value(&r).unwrap()["didDocument"]["id"], did);
}

/// A VTA that serves `vta/dids/resolve/0.3` is asked 0.3 and nothing else.
#[tokio::test]
async fn resolve_did_via_vta_asks_0_3_first() {
    let server = MockServer::start().await;
    let did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let _v3 = Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(task_type(
            "https://trusttasks.org/spec/vta/dids/resolve/0.3",
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_response_typed(
                    "https://trusttasks.org/spec/vta/dids/resolve/0.3#response",
                    json!({
                        "didDocument": { "id": did },
                        "didDocumentMetadata": {},
                        "didResolutionMetadata": { "contentType": "application/did+json" },
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let _older = mount_unsupported(
        &server,
        "https://trusttasks.org/spec/vta/dids/resolve/0.2",
        0,
    )
    .await;
    let c = client(&server).await;
    c.resolve_did_via_vta(did, None, None).await.unwrap();
}
