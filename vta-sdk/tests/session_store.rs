//! Coverage for `vta_sdk::session::SessionStore` and its backends.
//!
//! Three test layers:
//!   1. **Backend ops** — pure storage round-trips with the in-memory
//!      backend (`store_direct`, `store_pending_rotation`,
//!      `loaded_session`, `session_status`, `logout`).
//!   2. **Backend selection** — what `SessionStore::new(...)` resolves to when
//!      no backend feature is compiled in. There is no longer a silent
//!      plaintext fallback (#1027), so this asserts a refusal. `FileBackend`'s
//!      own round-trip and file-mode coverage lives in unit tests beside it in
//!      `session/backends/file.rs`, where it runs under the workspace's
//!      unified feature set instead of being cfg'd out of every CI run.
//!   3. **Network paths** — `login` / `ensure_authenticated` /
//!      `rotate_key` against a `wiremock` server, using `did:key` DIDs
//!      so TDK's resolver doesn't need outbound DNS.
//!
//! The layer-3 stubs serve `POST /trust-tasks` — the Trust-Task HTTPS binding —
//! and answer with a `#response` document whose `payload` is what the client
//! returns. They used to serve bespoke REST routes (`GET /config`,
//! `GET|POST|DELETE /acl…`), which the SDK no longer calls. Nothing caught the
//! drift because nothing compiled this file: it is gated on `session` +
//! `test-support`, and no CI step built that pair until one was added for
//! exactly this class of rot.

#![cfg(all(feature = "session", feature = "test-support"))]

use std::time::{SystemTime, UNIX_EPOCH};

use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use ed25519_dalek::SigningKey;
use serde_json::json;
#[cfg(not(any(
    feature = "keyring",
    feature = "azure-secrets",
    feature = "config-session"
)))]
use tempfile::tempdir;
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_key::ed25519_multibase_pubkey;
use vta_sdk::http::EndpointPolicy;
use vta_sdk::session::testing::InMemorySessionBackend;
use vta_sdk::session::{
    SessionStore, TokenStatus, VtaEndpoint, resolve_vta_endpoint,
    resolve_vta_endpoint_with_resolver, resolve_vta_endpoint_with_resolver_and_policy,
    resolve_vta_url,
};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ── Test fixtures ───────────────────────────────────────────────────

fn store() -> SessionStore {
    SessionStore::with_backend(Box::new(InMemorySessionBackend::new()))
}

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

/// A `#response` document signed as the VTA these tests talk to.
///
/// Every test in this file points its client at `did_key_from_seed(0x20)`, and
/// since #1341 the client verifies the proof on each reply and binds its signer
/// to that DID. So the stub has to sign as the VTA it is standing in for — which
/// is what a real one does, and what makes these tests exercise the check rather
/// than sidestep it.
async fn signed_reply(type_uri: &str, payload: serde_json::Value) -> serde_json::Value {
    let (vta_did, vta_priv) = did_key_from_seed(0x20);
    let mut doc: trust_tasks_rs::TrustTask<serde_json::Value> = serde_json::from_value(json!({
        "id": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "issuer": vta_did,
        "type": type_uri,
        "issuedAt": "2026-01-01T00:00:00Z",
        "payload": payload,
    }))
    .expect("a well-formed Trust-Task document");
    vta_sdk::trust_task_sign::sign_in_place(&mut doc, &vta_did, &vta_priv)
        .await
        .expect("sign the mock VTA's reply");
    serde_json::to_value(doc).expect("serialise the signed reply")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ── Backend round-trips (no network) ────────────────────────────────

#[test]
fn store_direct_round_trips_through_loaded_session() {
    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    s.store_direct("k", &did, &pk, &vta_did).unwrap();

    assert!(s.has_session("k"));
    let info = s.loaded_session("k").unwrap();
    assert_eq!(info.client_did, did);
    assert_eq!(info.vta_did.as_deref(), Some(vta_did.as_str()));
    assert_eq!(info.private_key_multibase, pk);
}

#[test]
fn store_pending_rotation_marks_needs_rotation() {
    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    s.store_pending_rotation("k", &did, &pk, &vta_did).unwrap();

    // The needs_rotation flag isn't directly visible via SessionInfo,
    // but `session_status` returns TokenStatus::None (no token yet).
    let status = s.session_status("k").unwrap();
    assert_eq!(status.client_did, did);
    assert!(matches!(status.token_status, TokenStatus::None));
}

#[test]
fn logout_clears_entry() {
    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    s.store_direct("k", &did, &pk, &vta_did).unwrap();
    assert!(s.has_session("k"));
    s.logout("k");
    assert!(!s.has_session("k"));
    assert!(s.loaded_session("k").is_none());
    assert!(s.session_status("k").is_none());
}

#[test]
fn has_session_false_for_missing_entry() {
    let s = store();
    assert!(!s.has_session("never-stored"));
    assert!(s.loaded_session("never-stored").is_none());
}

#[test]
fn session_status_none_when_no_token_cached() {
    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    s.store_direct("k", &did, &pk, &vta_did).unwrap();
    let status = s.session_status("k").unwrap();
    assert!(matches!(status.token_status, TokenStatus::None));
}

// ── Backend selection ───────────────────────────────────────────────
//
// Under a workspace test run the `keyring` feature is unified on (pnm-cli /
// cnm-cli enable it), so `default_backend` returns `KeyringBackend` and the
// tests below are cfg'd out. That was already true of the `FileBackend` tests
// that used to live here — which is why their round-trip and file-mode coverage
// moved into unit tests beside the backend, where the workspace's unified
// feature set actually runs them. What remains here is only the selection
// contract, which cannot be observed from inside the module.

/// With no backend feature compiled in, a session store must refuse rather than
/// invent somewhere to put a private key.
///
/// This replaces `file_backend_round_trips_via_session_store_new`, which
/// asserted the opposite: that the feature cascade silently landed on
/// `FileBackend` and wrote `sessions.json` at the process umask. That fallback
/// is gone — a store holding an admin key is now always an explicit choice.
#[cfg(not(any(
    feature = "keyring",
    feature = "azure-secrets",
    feature = "config-session"
)))]
#[test]
fn no_compiled_backend_refuses_to_store_a_session() {
    let dir = tempdir().unwrap();
    let store = SessionStore::new("test-svc", dir.path().to_path_buf());

    let (did, pk) = did_key_from_seed(0x30);
    let (vta_did, _) = did_key_from_seed(0x40);

    let err = store
        .store_direct("file-k", &did, &pk, &vta_did)
        .expect_err("a build with no session store must not persist a private key");
    let msg = err.to_string();
    assert!(
        msg.contains("VTI_SECURE_STORE"),
        "the refusal must name the deliberate opt-out, got: {msg}"
    );

    assert!(
        !dir.path().join("sessions.json").exists(),
        "refusing to store must not leave a plaintext file behind"
    );
}

/// Pointing at a non-existent path must not panic; load returns None.
#[cfg(not(any(
    feature = "keyring",
    feature = "azure-secrets",
    feature = "config-session"
)))]
#[test]
fn load_on_missing_dir_returns_none() {
    let store = SessionStore::new(
        "test-svc",
        std::path::PathBuf::from("/tmp/never-created-vta-sdk-tests-xyz"),
    );
    assert!(!store.has_session("missing"));
    assert!(store.loaded_session("missing").is_none());
}

// ── Network paths via wiremock ──────────────────────────────────────

async fn mount_challenge(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_CHALLENGE_0_1,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "challenge": "c-nonce-0123456789abcdef",
            "sessionId": "sess",
            "expiresAt": "2099-12-31T23:59:59Z"
        })))
        .mount(server)
        .await;
}

/// Mount the canonical authenticate response. `issuedAt: 1970-01-01`
/// anchors the absolute access-expiry epoch at `expiresIn` so test
/// assertions on `access_expires_at` see exactly `expires_at`.
async fn mount_authenticate(server: &MockServer, expires_at: u64) {
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "session": {
                "id": "sess",
                "subject": "did:example:caller",
                "issuedAt": "1970-01-01T00:00:00Z",
                "expiresAt": "2099-12-31T23:59:59Z",
                "amr": ["did"],
                "acr": "aal1"
            },
            "tokens": {
                "accessToken": "access-jwt",
                "tokenType": "Bearer",
                "expiresIn": expires_at
            }
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn login_authenticates_and_persists_token() {
    let server = MockServer::start().await;
    mount_challenge(&server).await;
    let future = now_secs() + 3600;
    mount_authenticate(&server, future).await;

    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    let bundle = CredentialBundle::new(&did, &pk, &vta_did);

    let result = s.login(&bundle, &server.uri(), "k").await.unwrap();
    assert_eq!(result.client_did, did);
    assert_eq!(result.vta_did.as_deref(), Some(vta_did.as_str()));

    let status = s.session_status("k").unwrap();
    match status.token_status {
        TokenStatus::Valid { expires_in_secs } => assert!(expires_in_secs > 3000),
        other => panic!("expected Valid token, got {other:?}"),
    }
}

#[tokio::test]
async fn login_propagates_challenge_failure() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_CHALLENGE_0_1,
        ))
        .respond_with(ResponseTemplate::new(401).set_body_string("nope"))
        .mount(&server)
        .await;

    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    let bundle = CredentialBundle::new(&did, &pk, &vta_did);
    let err = s.login(&bundle, &server.uri(), "k").await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("challenge request failed")
            || msg.contains("401")
            || msg.contains("authentication failed"),
        "expected challenge-failure surface, got: {msg}"
    );
    assert!(
        !s.has_session("k"),
        "a credential that failed to authenticate must not be stored"
    );
}

/// A bundle naming a VTA that cannot be reached must not become the stored
/// session. Every later command resolves the session's `vta_did`, so storing
/// it before authenticating would bind them to whatever VTA the bundle named.
#[tokio::test]
async fn login_against_an_unreachable_vta_persists_no_session() {
    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    let bundle = CredentialBundle::new(&did, &pk, &vta_did);

    // Nothing listens on port 1 of loopback, so the connect fails at once.
    let err = s
        .login(&bundle, "http://127.0.0.1:1", "k")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("could not connect")
            || err.to_string().contains("error sending request"),
        "expected a connection failure, got: {err}"
    );
    assert!(!s.has_session("k"));
    assert!(s.loaded_session("k").is_none());
}

/// A failed login leaves an existing session under the same key as it was.
#[tokio::test]
async fn failed_login_keeps_the_existing_session() {
    let s = store();
    let (old_did, old_pk) = did_key_from_seed(0x30);
    let (vta_did, _) = did_key_from_seed(0x20);
    s.store_direct("k", &old_did, &old_pk, &vta_did).unwrap();

    let (new_did, new_pk) = did_key_from_seed(0x10);
    let (other_vta, _) = did_key_from_seed(0x40);
    let bundle = CredentialBundle::new(&new_did, &new_pk, &other_vta);
    assert!(s.login(&bundle, "http://127.0.0.1:1", "k").await.is_err());

    let kept = s.loaded_session("k").expect("existing session is kept");
    assert_eq!(kept.client_did, old_did);
    assert_eq!(kept.vta_did.as_deref(), Some(vta_did.as_str()));
}

#[tokio::test]
async fn ensure_authenticated_returns_cached_token_if_valid() {
    // Pre-populate a session with a token expiring far in the future, then
    // remove every mock. ensure_authenticated for the same origin should NOT
    // touch the network: any HTTP attempt would now 404 and fail the call.
    let server = MockServer::start().await;
    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);

    mount_challenge(&server).await;
    let future = now_secs() + 3600;
    mount_authenticate(&server, future).await;
    let bundle = CredentialBundle::new(&did, &pk, &vta_did);
    s.login(&bundle, &server.uri(), "k").await.unwrap();
    server.reset().await;

    let token = s.ensure_authenticated(&server.uri(), "k").await.unwrap();
    assert_eq!(token, "access-jwt");

    // The binding is to the origin, not the full URL: a path on the same server
    // (the VTC mounts its API under `/v1`) reuses the token.
    let token = s
        .ensure_authenticated(&format!("{}/v1", server.uri()), "k")
        .await
        .unwrap();
    assert_eq!(token, "access-jwt");
}

#[tokio::test]
async fn ensure_authenticated_does_not_reuse_a_token_for_another_origin() {
    let issuer = MockServer::start().await;
    mount_challenge(&issuer).await;
    mount_authenticate(&issuer, now_secs() + 3600).await;

    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    let bundle = CredentialBundle::new(&did, &pk, &vta_did);
    s.login(&bundle, &issuer.uri(), "k").await.unwrap();

    // A different origin (same host, different port) that refuses to
    // authenticate. Returning the cached token would succeed without ever
    // contacting it; re-authenticating reaches it and fails.
    let other = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_CHALLENGE_0_1,
        ))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .expect(1)
        .mount(&other)
        .await;

    let result = s.ensure_authenticated(&other.uri(), "k").await;
    assert!(
        result.is_err(),
        "a token issued for one origin must not be returned for another"
    );
}

#[tokio::test]
async fn ensure_authenticated_re_authenticates_when_token_expired() {
    let server = MockServer::start().await;
    mount_challenge(&server).await;
    // Two sequential responses: first auth gives an expired token, second
    // gives a fresh one. wiremock matches in registration order with
    // up_to_n_times.
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "session": {
                "id": "sess",
                "subject": "did:example:caller",
                "issuedAt": "1970-01-01T00:00:00Z",
                "expiresAt": "2099-12-31T23:59:59Z",
                "amr": ["did"],
                "acr": "aal1"
            },
            "tokens": {
                "accessToken": "expired",
                "tokenType": "Bearer",
                "expiresIn": 100_u64
            }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let future = now_secs() + 3600;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "session": {
                "id": "sess",
                "subject": "did:example:caller",
                "issuedAt": "1970-01-01T00:00:00Z",
                "expiresAt": "2099-12-31T23:59:59Z",
                "amr": ["did"],
                "acr": "aal1"
            },
            "tokens": {
                "accessToken": "fresh",
                "tokenType": "Bearer",
                "expiresIn": future
            }
        })))
        .mount(&server)
        .await;

    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    let bundle = CredentialBundle::new(&did, &pk, &vta_did);
    s.login(&bundle, &server.uri(), "k").await.unwrap();

    // Cached token is expired → ensure_authenticated runs a new
    // challenge-response and returns the fresh token.
    let token = s.ensure_authenticated(&server.uri(), "k").await.unwrap();
    assert_eq!(token, "fresh");
}

#[tokio::test]
async fn ensure_authenticated_errors_when_no_session() {
    let s = store();
    let err = s
        .ensure_authenticated("http://localhost", "missing")
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("Not authenticated"),
        "expected 'Not authenticated' guidance, got: {msg}"
    );
}

#[tokio::test]
async fn ensure_authenticated_errors_when_pending_vta_binding() {
    // store_pending_vta_binding leaves vta_did = None. require_vta_did
    // (gated on entry to ensure_authenticated) must reject this state
    // with operator-actionable guidance.
    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    s.store_pending_vta_binding("k", &did, &pk).unwrap();
    let err = s
        .ensure_authenticated("http://localhost", "k")
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("setup continue") || msg.contains("VTA"),
        "expected pending-binding guidance, got: {msg}"
    );
}

#[tokio::test]
async fn ensure_authenticated_runs_full_rotation_flow() {
    // Pending-rotation session: first auth as the temp DID succeeds,
    // then ensure_authenticated fetches the temp DID's ACL entry, mints
    // a fresh did:key, creates a new ACL entry, runs a *second*
    // challenge-response as the new DID, and best-effort deletes the
    // temp ACL entry.
    let server = MockServer::start().await;
    mount_challenge(&server).await;

    let (temp_did, temp_pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);

    let future = now_secs() + 3600;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "session": {
                "id": "sess",
                "subject": "did:example:caller",
                "issuedAt": "1970-01-01T00:00:00Z",
                "expiresAt": "2099-12-31T23:59:59Z",
                "amr": ["did"],
                "acr": "aal1"
            },
            "tokens": {
                "accessToken": "temp-token",
                "tokenType": "Bearer",
                "expiresIn": future
            }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "session": {
                "id": "sess",
                "subject": "did:example:caller",
                "issuedAt": "1970-01-01T00:00:00Z",
                "expiresAt": "2099-12-31T23:59:59Z",
                "amr": ["did"],
                "acr": "aal1"
            },
            "tokens": {
                "accessToken": "rotated-token",
                "tokenType": "Bearer",
                "expiresIn": future
            }
        })))
        .mount(&server)
        .await;

    // `acl/swap-key/0.1`, dispatched on the Trust-Task binding — **not** a
    // bespoke `POST /acl/swap`, which the SDK stopped calling in #1309 when
    // rotation was unified across REST, DIDComm and TSP. This stub was the one
    // the migration missed; the rest of the file had already moved, and the
    // header above describes the world it did not reach.
    //
    // One atomic operation, and the reason this is a single mock where it used
    // to be three. Rotation was read-the-entry, create-under-the-new-DID,
    // delete-the-temp; `acl/swap-key` moves the entry's role and contexts onto
    // the new DID in one step, so there is no window in which both DIDs are
    // privileged. The new DID is minted inside `rotate_key` and unknown here,
    // which is exactly why the swap carries a VP-JWT proving control of it
    // rather than the caller naming it.
    //
    // Matched on the document `type` and on `payload.currentSubject`, not on
    // the path alone. A mock that answered any POST to the binding would go
    // green while rotation dispatched the wrong task entirely — which is the
    // failure that reached `main` here, one layer up.
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/acl/swap-key/0.1",
            "payload": { "currentSubject": temp_did.clone() },
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_reply(
                    "https://trusttasks.org/spec/acl/swap-key/0.1#response",
                    // The canonical wire spelling, which is NOT the old REST body:
                    // `subject`/`scopes`, not `did`/`allowed_contexts`.
                    // `AclEntryResponse` renames both, so a stub written from the
                    // field names decodes to "missing field `subject`" — which is
                    // the second half of the same migration, and the reason a mock
                    // matched only on the path would have been worse than the red
                    // it replaced.
                    json!({
                        "entry": {
                            "subject": "did:key:zNew",
                            "role": "admin",
                            "label": "ops",
                            "scopes": ["primary"],
                            "createdAt": "2023-11-14T22:13:20Z",
                            "createdBy": "did:key:zGranter",
                        }
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let s = store();
    s.store_pending_rotation("k", &temp_did, &temp_pk, &vta_did)
        .unwrap();

    let token = s.ensure_authenticated(&server.uri(), "k").await.unwrap();
    assert_eq!(token, "rotated-token");

    // After rotation, the session reflects the *new* DID, not the temp.
    let info = s.loaded_session("k").unwrap();
    assert_ne!(info.client_did, temp_did, "rotation must replace temp DID");
    assert!(info.client_did.starts_with("did:key:"));

    // The granter the swap answered with is kept for the rotated session: the
    // new DID holds no admin role, so it could not read its own entry back
    // with `acl/show`, and pairing checks this against the DID it was told.
    assert_eq!(s.granted_by("k").as_deref(), Some("did:key:zGranter"));
}

/// `upgrade_to_post_quantum` moves a did:key session's ACL entry onto a fresh
/// post-quantum did:peer through the same `acl/swap-key` the pending rotation
/// sends, confirms by signing in as the new identity, and only then replaces
/// the session.
#[tokio::test]
async fn upgrade_to_post_quantum_swaps_onto_a_pq_peer() {
    let server = MockServer::start().await;
    mount_challenge(&server).await;
    let future = now_secs() + 3600;
    // The did:key signs in first; the did:peer's sign-in after the swap is the
    // confirmation, and its token is the one kept.
    for token in ["old-token", "pq-token"] {
        let times = if token == "old-token" { Some(1) } else { None };
        let mut mock = Mock::given(method("POST"))
            .and(path("/trust-tasks"))
            .and(header(
                "Trust-Task",
                vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5,
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "session": {
                    "id": "sess",
                    "subject": "did:example:caller",
                    "issuedAt": "1970-01-01T00:00:00Z",
                    "expiresAt": "2099-12-31T23:59:59Z",
                    "amr": ["did"],
                    "acr": "aal1"
                },
                "tokens": { "accessToken": token, "tokenType": "Bearer", "expiresIn": future }
            })));
        if let Some(n) = times {
            mock = mock.up_to_n_times(n);
        }
        mock.mount(&server).await;
    }
    let (did, pk) = did_key_from_seed(0x40);
    let (vta_did, _) = did_key_from_seed(0x20);
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/acl/swap-key/0.1",
            "payload": { "currentSubject": did.clone() },
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_reply(
                    "https://trusttasks.org/spec/acl/swap-key/0.1#response",
                    json!({
                        "entry": {
                            "subject": "did:peer:2.new",
                            "role": "admin",
                            "scopes": ["primary"],
                            "createdAt": "2023-11-14T22:13:20Z",
                            "createdBy": "did:key:zGranter",
                        }
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let s = store();
    s.store_direct("k", &did, &pk, &vta_did).unwrap();
    let upgrade = s.upgrade_to_post_quantum(&server.uri(), "k").await.unwrap();
    assert_eq!(upgrade.previous_did, did);
    assert!(upgrade.client_did.starts_with("did:peer:2"));

    let info = s.loaded_session("k").unwrap();
    assert_eq!(info.client_did, upgrade.client_did);
    assert!(s.is_post_quantum("k"));
    // The identity it moved onto publishes ML-KEM-1024 for hybrid DIDComm.
    assert!(s.has_ml_kem_key("k"));
    assert!(s.holder_key("k").unwrap().unwrap().signs_post_quantum());
    // The granter moves with the entry (VTI-CLT-029).
    assert_eq!(s.granted_by("k").as_deref(), Some("did:key:zGranter"));
}

/// A post-quantum session minted before the identity carried an ML-KEM-1024
/// key (ML-DSA-65 signing, X25519 key agreement only) is not "already
/// post-quantum": re-running `upgrade_to_post_quantum` moves its ACL entry
/// onto a fresh identity that holds the ML-KEM key, through the same
/// `acl/swap-key` — signed as the old did:peer — and the same confirming
/// sign-in.
#[tokio::test]
async fn upgrade_to_post_quantum_moves_an_ml_dsa_only_session_onto_ml_kem() {
    let server = MockServer::start().await;
    mount_challenge(&server).await;
    let future = now_secs() + 3600;
    for token in ["old-token", "pq-token"] {
        let times = if token == "old-token" { Some(1) } else { None };
        let mut mock = Mock::given(method("POST"))
            .and(path("/trust-tasks"))
            .and(header(
                "Trust-Task",
                vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5,
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "session": {
                    "id": "sess",
                    "subject": "did:example:caller",
                    "issuedAt": "1970-01-01T00:00:00Z",
                    "expiresAt": "2099-12-31T23:59:59Z",
                    "amr": ["did"],
                    "acr": "aal1"
                },
                "tokens": { "accessToken": token, "tokenType": "Bearer", "expiresIn": future }
            })));
        if let Some(n) = times {
            mock = mock.up_to_n_times(n);
        }
        mock.mount(&server).await;
    }
    let (vta_did, _) = did_key_from_seed(0x20);
    // The session an older pnm stored: the identity's keys without the
    // ML-KEM-1024 one.
    let mut old = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap();
    old.secrets
        .retain(|e| e.key_type != vta_sdk::keys::KeyType::MlKem1024);
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/acl/swap-key/0.1",
            "payload": { "currentSubject": old.did.clone() },
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_reply(
                    "https://trusttasks.org/spec/acl/swap-key/0.1#response",
                    json!({
                        "entry": {
                            "subject": "did:peer:2.new",
                            "role": "admin",
                            "scopes": ["primary"],
                            "createdAt": "2023-11-14T22:13:20Z",
                            "createdBy": "did:key:zGranter",
                        }
                    }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let s = store();
    s.store_direct_pq("k", &old, &vta_did).unwrap();
    assert!(s.is_post_quantum("k"));
    assert!(!s.has_ml_kem_key("k"));

    let upgrade = s.upgrade_to_post_quantum(&server.uri(), "k").await.unwrap();
    assert_eq!(upgrade.previous_did, old.did);
    assert_ne!(upgrade.client_did, old.did);
    assert!(upgrade.client_did.starts_with("did:peer:2"));
    assert!(s.is_post_quantum("k"));
    assert!(s.has_ml_kem_key("k"));
    assert!(s.holder_key("k").unwrap().unwrap().signs_post_quantum());
    assert_eq!(s.granted_by("k").as_deref(), Some("did:key:zGranter"));
}

/// A post-quantum session has nothing to upgrade to, and says so before it
/// asks the VTA anything.
#[tokio::test]
async fn upgrade_to_post_quantum_refuses_a_pq_session() {
    let server = MockServer::start().await;
    let (vta_did, _) = did_key_from_seed(0x20);
    let bundle = vta_sdk::did_peer::mint_pq_client_peer(Some("did:web:mediator.example")).unwrap();
    let s = store();
    s.store_direct_pq("k", &bundle, &vta_did).unwrap();
    let err = s
        .upgrade_to_post_quantum(&server.uri(), "k")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("already post-quantum"), "{err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// A session still pending its first rotation is refused: setup finishes
/// first.
#[tokio::test]
async fn upgrade_to_post_quantum_refuses_a_pending_rotation() {
    let server = MockServer::start().await;
    let (did, pk) = did_key_from_seed(0x41);
    let (vta_did, _) = did_key_from_seed(0x20);
    let s = store();
    s.store_pending_rotation("k", &did, &pk, &vta_did).unwrap();
    let err = s
        .upgrade_to_post_quantum(&server.uri(), "k")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("pending its first rotation"), "{err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[test]
fn granted_by_is_none_for_a_session_that_never_rotated() {
    let s = store();
    let (did, pk) = did_key_from_seed(0x30);
    let (vta_did, _) = did_key_from_seed(0x31);
    s.store_direct("k", &did, &pk, &vta_did).unwrap();
    assert_eq!(s.granted_by("k"), None);
    assert_eq!(s.granted_by("absent"), None);
}

#[tokio::test]
async fn ensure_authenticated_rotation_leaves_the_temp_did_authoritative_on_failure() {
    // This used to assert that a failed `GET /acl/{temp_did}` bailed *before*
    // the delete, so the temp entry survived. That hazard is gone: rotation is
    // one atomic `acl/swap-key`, not read-create-delete, so there is no
    // half-applied state to protect against.
    //
    // What still matters is the caller-visible half — a refused swap must leave
    // the stored session on the temp DID, so the operator can fix the ACL and
    // retry with the credential they still hold.
    let server = MockServer::start().await;
    mount_challenge(&server).await;
    let future = now_secs() + 3600;
    mount_authenticate(&server, future).await;

    let (temp_did, temp_pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);

    // The swap is the `acl/swap-key` Trust Task on every transport; over REST
    // it posts to `/trust-tasks`.
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "type": "https://trusttasks.org/spec/acl/swap-key/0.1"
        })))
        .respond_with(ResponseTemplate::new(403).set_body_string("no entry for the temp DID"))
        .mount(&server)
        .await;

    let s = store();
    s.store_pending_rotation("k", &temp_did, &temp_pk, &vta_did)
        .unwrap();

    let err = s
        .ensure_authenticated(&server.uri(), "k")
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("acl/swap-key failed"),
        "the error must name the operation that refused, got: {msg}"
    );
    assert!(
        msg.contains("import-did"),
        "and the remedy an operator can act on, got: {msg}"
    );

    // The session is still the temp DID, so the retry has a credential to use.
    let info = s.loaded_session("k").unwrap();
    assert_eq!(info.client_did, temp_did);
}

// ── connect() with URL override (REST path) ─────────────────────────

#[tokio::test]
async fn connect_with_url_override_uses_rest_and_attaches_token() {
    let server = MockServer::start().await;
    mount_challenge(&server).await;
    let future = now_secs() + 3600;
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_AUTH_AUTHENTICATE_0_5,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "session": {
                "id": "sess",
                "subject": "did:example:caller",
                "issuedAt": "1970-01-01T00:00:00Z",
                "expiresAt": "2099-12-31T23:59:59Z",
                "amr": ["did"],
                "acr": "aal1"
            },
            "tokens": {
                "accessToken": "connect-token",
                "tokenType": "Bearer",
                "expiresIn": future
            }
        })))
        .mount(&server)
        .await;
    // Authenticated request after connect() returns: should carry the
    // token established during the auth round-trip.
    // `get_config()` dispatches `config/show/0.1`; the bearer assertion is the
    // point of the call, so it stays on the binding endpoint.
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/config/show/0.1"
        })))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer connect-token",
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_reply(
                    "https://trusttasks.org/spec/config/show/0.1#response",
                    json!({ "fields": [] }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);
    s.store_direct("k", &did, &pk, &vta_did).unwrap();

    let client = s.connect("k", Some(&server.uri()), None).await.unwrap();
    // Round-trip an authenticated call to prove the token was attached.
    client.get_config().await.unwrap();
}

// ── resolve_vta_url / resolve_vta_endpoint URL-fallback paths ───────
//
// These exercise the cache-resolver-fails → `url_from_did` fallback
// that runs against unreachable / unresolvable DIDs (the `did:web:`
// path looks up nothing on the network in test).

#[tokio::test]
async fn resolve_vta_url_falls_back_to_did_web_parse() {
    // The cache resolver tries to fetch `did:web:nonexistent.invalid`
    // and fails, so `resolve_vta_url` falls through to `url_from_did`,
    // which strips `did:web:` and produces `https://<host>`.
    let url = resolve_vta_url("did:web:vta.example.invalid")
        .await
        .unwrap();
    assert_eq!(url, "https://vta.example.invalid");
}

#[tokio::test]
async fn resolve_vta_url_falls_back_to_did_webvh_parse() {
    let url = resolve_vta_url("did:webvh:Qabc:vta.example.invalid:primary")
        .await
        .unwrap();
    assert_eq!(url, "https://vta.example.invalid");
}

#[tokio::test]
async fn resolve_vta_url_decodes_percent_encoded_port() {
    // `:` in the host segment is percent-encoded as `%3A`. The
    // fallback parser must decode it so the URL is usable.
    let url = resolve_vta_url("did:web:vta.example.invalid%3A8100")
        .await
        .unwrap();
    assert_eq!(url, "https://vta.example.invalid:8100");
}

#[tokio::test]
async fn resolve_vta_url_unparseable_did_errors() {
    // `did:key:` doesn't have a host segment — `url_from_did` returns
    // None, so `resolve_vta_url` errors with operator-actionable
    // guidance.
    let err = resolve_vta_url("did:key:z6Mkpub").await.unwrap_err();
    assert!(err.to_string().contains("Could not determine VTA URL"));
}

#[tokio::test]
async fn resolve_vta_endpoint_falls_back_to_rest_for_did_web() {
    let endpoint = resolve_vta_endpoint("did:web:vta.example.invalid")
        .await
        .unwrap();
    match endpoint {
        VtaEndpoint::Rest { url } => assert_eq!(url, "https://vta.example.invalid"),
        // `VtaEndpoint` is `#[non_exhaustive]`; any non-Rest transport is a
        // failure here, so catch the rest in one arm.
        _ => panic!("expected Rest fallback, got a non-Rest transport"),
    }
}

#[tokio::test]
async fn resolve_vta_endpoint_unparseable_did_errors() {
    let err = match resolve_vta_endpoint("did:key:z6Mkpub").await {
        Ok(_) => panic!("expected unparseable did:key to fail resolution"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("Could not determine VTA URL"));
}

// ── Endpoint policy on DID-advertised REST URLs ─────────────────────

const SEEDED_VTA: &str = "did:web:vta.example";

/// A resolver holding one document for [`SEEDED_VTA`], offline.
async fn resolver_serving(services: serde_json::Value) -> DIDCacheClient {
    let doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": SEEDED_VTA,
        "service": services,
    });
    let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("local DID cache");
    client
        .add_did_document(
            SEEDED_VTA,
            serde_json::from_value(doc).expect("fixture document"),
        )
        .await;
    client
}

async fn rest_only(rest: &str) -> DIDCacheClient {
    resolver_serving(json!([
        { "id": format!("{SEEDED_VTA}#vta-rest"), "type": "VTARest", "serviceEndpoint": rest }
    ]))
    .await
}

fn refusal(result: Result<VtaEndpoint, Box<dyn std::error::Error>>) -> String {
    match result {
        Ok(_) => panic!("expected the endpoint to be refused"),
        Err(e) => e.to_string(),
    }
}

#[tokio::test]
async fn resolve_vta_endpoint_refuses_a_metadata_rest_url() {
    let r = rest_only("http://169.254.169.254/latest/meta-data/").await;
    refusal(resolve_vta_endpoint_with_resolver(SEEDED_VTA, &r).await);
    // Not even with private endpoints allowed.
    refusal(
        resolve_vta_endpoint_with_resolver_and_policy(
            SEEDED_VTA,
            &r,
            EndpointPolicy::private_allowed(),
        )
        .await,
    );
}

#[tokio::test]
async fn resolve_vta_endpoint_refuses_a_userinfo_rest_url() {
    let r = rest_only("https://user:pw@vta.example").await;
    let msg = refusal(resolve_vta_endpoint_with_resolver(SEEDED_VTA, &r).await);
    assert!(
        !msg.contains("pw@"),
        "credentials must not be echoed: {msg}"
    );
}

#[tokio::test]
async fn resolve_vta_endpoint_private_rest_url_needs_the_opt_in() {
    let r = rest_only("https://10.0.0.5").await;
    let msg = refusal(
        resolve_vta_endpoint_with_resolver_and_policy(
            SEEDED_VTA,
            &r,
            EndpointPolicy::public_only(),
        )
        .await,
    );
    assert!(msg.contains("VTA_ALLOW_PRIVATE_ENDPOINTS"), "{msg}");

    match resolve_vta_endpoint_with_resolver_and_policy(
        SEEDED_VTA,
        &r,
        EndpointPolicy::private_allowed(),
    )
    .await
    .expect("accepted with the opt-in")
    {
        VtaEndpoint::Rest { url } => assert_eq!(url, "https://10.0.0.5"),
        _ => panic!("expected a REST endpoint"),
    }
}

#[tokio::test]
async fn resolve_vta_endpoint_accepts_loopback_http() {
    let r = rest_only("http://127.0.0.1:8100").await;
    match resolve_vta_endpoint_with_resolver(SEEDED_VTA, &r)
        .await
        .expect("loopback http is accepted for local development")
    {
        VtaEndpoint::Rest { url } => assert_eq!(url, "http://127.0.0.1:8100"),
        _ => panic!("expected a REST endpoint"),
    }
}

/// The REST URL rides along in the mediator variants, so a refused one fails
/// the whole resolution rather than being carried onward.
#[tokio::test]
async fn resolve_vta_endpoint_refuses_a_bad_rest_url_beside_a_mediator() {
    let r = resolver_serving(json!([
        { "id": format!("{SEEDED_VTA}#vta-didcomm"), "type": "DIDCommMessaging",
          "serviceEndpoint": "did:web:mediator.example" },
        { "id": format!("{SEEDED_VTA}#vta-rest"), "type": "VTARest",
          "serviceEndpoint": "http://169.254.169.254/" },
    ]))
    .await;
    refusal(resolve_vta_endpoint_with_resolver(SEEDED_VTA, &r).await);
}

#[tokio::test]
async fn connect_url_override_falls_back_to_rest() {
    // A session bound to an unresolvable did:key VTA still connects over
    // REST when the operator passes `--url`. Resolution (priority 2) yields
    // nothing usable for a did:key, and the authenticated DIDComm-status
    // discovery (priority 3) finds no live mediator (the status endpoint
    // isn't mounted → errors → None), so connect falls back to REST-only.
    let server = MockServer::start().await;
    mount_challenge(&server).await;
    mount_authenticate(&server, now_secs() + 3600).await;

    let s = store();
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20); // did:key, no service entry
    s.store_direct("k", &did, &pk, &vta_did).unwrap();

    // Round-trip an authenticated call to prove the client is wired.
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/config/show/0.1"
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_reply(
                    "https://trusttasks.org/spec/config/show/0.1#response",
                    json!({ "fields": [] }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = s
        .connect("k", Some(&server.uri()), None)
        .await
        .expect("connect with url override");
    client.get_config().await.unwrap();
}

// ── connect() ───────────────────────────────────────────────────────

#[tokio::test]
async fn connect_errors_when_no_session() {
    let s = store();
    let err = match s.connect("missing", Some("http://localhost"), None).await {
        Ok(_) => panic!("expected connect to fail with no session"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("auth login") || err.to_string().contains("Not authenticated")
    );
}

// ── VtaClient::connect_auto ─────────────────────────────────────────
//
// The DIDComm arm needs a live mediator round-trip, so only the REST
// arm and the transport-selection guards are exercised here. The
// `rest_fallback = (!vta_url.is_empty()).then(...)` derivation on the
// DIDComm arm is unit-trivial and shared with `connect_didcomm`.

#[tokio::test]
async fn connect_auto_rest_authenticates_and_returns_token() {
    let server = MockServer::start().await;
    mount_challenge(&server).await;
    let future = now_secs() + 3600;
    mount_authenticate(&server, future).await;
    // An authenticated call must carry the token established at connect.
    Mock::given(method("POST"))
        .and(path("/trust-tasks"))
        .and(wiremock::matchers::body_partial_json(json!({
            "type": "https://trusttasks.org/spec/config/show/0.1"
        })))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer access-jwt",
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                signed_reply(
                    "https://trusttasks.org/spec/config/show/0.1#response",
                    json!({ "fields": [] }),
                )
                .await,
            ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);

    let connected = vta_sdk::client::VtaClient::connect_auto(vta_sdk::client::AutoConnect {
        vta_url: &server.uri(),
        vta_did: &vta_did,
        credential_did: &did,
        private_key_multibase: &pk,
        mediator_did: None,
    })
    .await
    .expect("REST connect_auto");

    // REST path surfaces the issued token so callers can cache it.
    let token = connected.rest_token.expect("rest path returns a token");
    assert_eq!(token.access_token, "access-jwt");
    // ...and the same token is attached to the client.
    connected.client.get_config().await.unwrap();
}

#[tokio::test]
async fn connect_auto_rest_requires_non_empty_url() {
    let (did, pk) = did_key_from_seed(0x10);
    let (vta_did, _) = did_key_from_seed(0x20);

    let result = vta_sdk::client::VtaClient::connect_auto(vta_sdk::client::AutoConnect {
        vta_url: "",
        vta_did: &vta_did,
        credential_did: &did,
        private_key_multibase: &pk,
        mediator_did: None,
    })
    .await;

    match result {
        Err(vta_sdk::error::VtaError::Validation(_)) => {}
        Ok(_) => panic!("empty url on the REST path must error"),
        Err(other) => panic!("expected Validation error, got {other:?}"),
    }
}
