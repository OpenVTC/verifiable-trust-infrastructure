//! The `MockVta` test-harness helper: a real, listening VTA on a random
//! loopback port that any HTTP client can drive — verified here by hitting the
//! unauthenticated `GET /health` over the wire (raw TCP, no client dep).

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vta_sdk::client::VtaClient;
use vta_test_support::MockVta;

/// Minimal HTTP/1.1 GET over a fresh TCP connection; returns the raw response.
async fn http_get(addr: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect to mock VTA");
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read response");
    String::from_utf8_lossy(&response).into_owned()
}

/// A client that can produce documents a conforming VTA accepts.
///
/// `mint_token` alone stopped being enough when the spine started enforcing
/// SPEC §7.2: every dispatched spec declares `recipient` REQUIRED (item 5b) and
/// 72 of them declare `proof` REQUIRED (item 7a), so a client needs the key
/// behind the DID its token names — not just the token. `seed` picks the
/// identity, so a test wanting two callers asks for two seeds.
async fn signing_client(mock: &MockVta, seed: u8, role: &str, contexts: Vec<String>) -> VtaClient {
    let vta_did = mock.vta_did().to_string();
    let (identity, token) = mock
        .ctx
        .mint_signing_identity(seed, role, contexts, &vta_did)
        .await;
    let client = VtaClient::new(mock.base_url()).with_identity(identity);
    client.set_token_async(token).await;
    client
}

#[tokio::test]
async fn mock_vta_serves_health_over_http() {
    let mock = MockVta::start().await;
    let addr = mock
        .base_url()
        .strip_prefix("http://")
        .expect("base_url is http://")
        .to_string();

    let response = http_get(&addr, "/health").await;

    assert!(
        response.starts_with("HTTP/1.1 200"),
        "expected 200 from /health, got:\n{response}"
    );
    // The health handler returns a JSON status body.
    assert!(
        response.contains("status"),
        "expected a status body, got:\n{response}"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn mock_vta_gates_authenticated_routes() {
    let mock = MockVta::start().await;
    let addr = mock.base_url().strip_prefix("http://").unwrap().to_string();

    // An authenticated route without a token must not be served as 200 — the
    // mock is a real VTA, auth gates and all.
    let response = http_get(&addr, "/keys").await;
    assert!(
        !response.starts_with("HTTP/1.1 200"),
        "an unauthenticated /keys must not return 200, got:\n{}",
        response.lines().next().unwrap_or("")
    );

    mock.shutdown().await;
}

// ── Provisionable MockVta: the OpenVTC bootstrap→join e2e seams (issue #406) ──

/// `start_provisionable` must serve a real, self-resolving `did:key` VTA DID —
/// not merely the signing `did:key` the cheap app now derives. This is the
/// VTA-identity half of Gap 1: only a real `did:key` lets the VTA sign the
/// authorization VC and seal the provision bundle. A harness drives provisioning
/// URL-direct with [`MockVta::base_url`] + [`MockVta::vta_did`] (no DID→URL
/// resolution); the SDK's URL-direct entry is
/// `vta_sdk::provision_client::provision_admin_rotated_via_rest` (covered by a
/// wiremock round-trip in `vta-sdk`'s `provision_client_e2e`).
#[tokio::test]
async fn provisionable_mock_exposes_a_real_vta_did() {
    let mock = MockVta::start_provisionable().await;
    let did = mock.vta_did();
    assert!(
        did.starts_with("did:key:z6Mk"),
        "expected a real ed25519 did:key, got {did}"
    );
    assert_ne!(
        did, "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD",
        "provisionable mock must not use the non-resolvable sentinel DID"
    );
    mock.shutdown().await;
}

/// Gap 3: a seeded webvh hosting server shows up in the real
/// `GET /webvh/servers` catalogue, so a DID-mint / join flow finds a server to
/// publish to. Auth uses [`TestAppContext::mint_token`] — the REST-only mock has
/// no ATM for the DIDComm-packed live handshake.
#[tokio::test]
async fn seeded_webvh_server_is_listed_over_http() {
    let mock = MockVta::start_provisionable().await;
    mock.seed_webvh_server("prod", "did:webvh:host.example.com")
        .await;

    let client = signing_client(&mock, 0x10, "admin", vec![]).await;

    let result = client
        .list_webvh_servers()
        .await
        .expect("list webvh servers");
    assert!(
        result
            .servers
            .iter()
            .any(|s| s.id == "prod" && s.did == "did:webvh:host.example.com"),
        "seeded server must appear in the catalogue, got {:?}",
        result.servers
    );

    mock.shutdown().await;
}

/// Full URL-direct provision against a **REST-only** MockVta, end to end:
/// `provision_admin_rotated_via_rest` authenticates via the DI-signed
/// `auth/authenticate/0.3` Trust Task (no DIDComm / ATM — the mock has none),
/// the VTA mints a fresh admin DID + issues the authorization VC + seals the
/// rotation bundle, and the client opens it. This is the round-trip that
/// failed with "ATM not configured" before the DI-signed REST auth path
/// existed; it ties together the #406 seams + the DI-auth fix.
#[tokio::test]
async fn url_direct_admin_rotation_round_trips_against_rest_only_mock() {
    use vta_sdk::provision_client::ProvisionAsk;
    use vta_sdk::provision_client::provision_admin_rotated_via_rest;
    use vta_sdk::provision_client::setup_key::EphemeralSetupKey;

    let mock = MockVta::start_provisionable().await;

    // Cold-start: authorize the setup did:key as super-admin so the relayer is
    // authorized and the holder VP passes the provision gate.
    let setup = EphemeralSetupKey::generate().expect("generate setup key");
    mock.grant_super_admin(&setup.did).await;

    let reply = provision_admin_rotated_via_rest(
        mock.base_url(),
        mock.vta_did(),
        setup.did.clone(),
        setup.private_key_multibase().to_string(),
        ProvisionAsk::vta_admin_rotated("ctx1"),
    )
    .await
    .expect("URL-direct admin rotation should round-trip against the REST-only mock");

    assert!(
        reply.admin_did.starts_with("did:key:"),
        "rotated admin must be a did:key, got {}",
        reply.admin_did
    );
    assert_ne!(
        reply.admin_did, setup.did,
        "rotation must mint a fresh admin DID, not echo the setup DID"
    );
    assert!(
        !reply.admin_private_key_mb.is_empty(),
        "rotated admin must carry its private key"
    );

    mock.shutdown().await;
}

/// Full server-managed `create_did_webvh` round-trip against a REST-only mock
/// with an in-process stub hosting service (#431): the VTA resolves the seeded
/// `did:webvh` server DID, reaches the stub's Trust-Task HTTPS binding through
/// its `WebVHHosting` origin, reserves a path (`did/check-name`), mints the
/// persona `did:webvh` via `didwebvh-rs`, and publishes the signed log
/// (`did/register`). The stub refuses unsigned requests and signs its answers,
/// so this also proves both halves of the proof exchange. Mirrors `url_direct_admin_rotation_round_trips_against_rest_only_mock`
/// for the persona-mint layer.
#[tokio::test]
async fn create_did_webvh_round_trips_against_stub_host() {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;

    let mock = MockVta::start_with_webvh_host().await;

    // Authenticate as a super-admin (mint-token shortcut — no live handshake).
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;

    let req = CreateDidWebvhRequest {
        context_id: "ctx1".into(),
        server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
        url: None,
        path: None,
        path_mode: Some(WebvhPathMode::AutoAssign),
        domain: None,
        label: None,
        portable: false,
        add_mediator_service: false,
        add_tsp_service: false,
        additional_services: None,
        pre_rotation_count: 0,
        did_document: None,
        did_log: None,
        set_primary: false,
        signing_key_id: None,
        ka_key_id: None,
        template: None,
        template_context: None,
        template_vars: Default::default(),
    };

    let res = client
        .create_did_webvh(req)
        .await
        .expect("create_did_webvh round-trip against the stub host");

    assert!(
        res.did.starts_with("did:webvh:"),
        "expected a minted did:webvh, got {}",
        res.did
    );
    assert_eq!(
        res.server_id.as_deref(),
        Some(MockVta::WEBVH_SERVER_ID),
        "result must record the server it was minted against"
    );
    assert!(
        res.mnemonic.is_some(),
        "a server-managed mint must return the server-assigned mnemonic"
    );
    assert!(!res.scid.is_empty(), "minted DID must carry an SCID");

    mock.shutdown().await;
}

/// The host's answers must carry its own proof. The stub signs with a key that
/// is not the one its DID document lists, while naming that document's method:
/// a forged answer over HTTPS, where TLS alone would not have caught it. The
/// reservation is refused before anything is minted or stored.
#[tokio::test]
async fn create_did_webvh_refuses_a_host_answer_not_signed_by_the_host() {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;

    let mock = MockVta::start_with_webvh_host().await;
    mock.forge_webvh_host_replies();
    let client = signing_client(&mock, 0x12, "admin", vec![]).await;

    let err = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect_err("a forged host answer must not reserve a slot");
    // A proof that fails against a cached key is checked again against a
    // fresh resolve, since the signer may have rotated (VTI-KEY-134). The
    // harness preseeds the stub host's document into the resolver chain, not
    // only its cache (`test_support::PreseededDidResolver`), so that fresh
    // resolve of `webvh-host.test` still finds the real document instead of
    // failing to fetch it — and this refusal is the forged proof's, not a
    // key-retrieval failure standing in for it.
    let msg = err.to_string();
    assert!(
        msg.contains("proof does not verify"),
        "refused for the forged proof: {err}"
    );
    let stored = vta_service::webvh_store::list_dids(&mock.ctx.webvh_ks)
        .await
        .unwrap();
    assert!(stored.is_empty(), "nothing is stored: {stored:?}");

    mock.shutdown().await;
}

/// Self-recovery from a failed publish (the DTTE / update path).
///
/// A webvh update commits local state before it can confirm the host received
/// the new version, so a publish that fails leaves the local head ahead of the
/// host. This must not wedge the DID: the confirmed-published marker must not
/// advance on a failed publish, and the next update must reconcile (re-publish
/// the pending log) and succeed. Before the reconcile guard, a failed publish
/// advanced the key counter and the DID looped forever.
#[tokio::test]
async fn a_failed_publish_does_not_wedge_the_did_and_the_next_update_recovers() {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;
    use vta_sdk::protocols::did_management::update::UpdateDidWebvhBody;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;

    let create = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("create server-managed DID against the stub host");
    let did = create.did;

    let confirmed = |did: &str| {
        let did = did.to_string();
        let ks = mock.ctx.webvh_ks.clone();
        async move {
            vta_service::webvh_store::get_published_version(&ks, &did)
                .await
                .unwrap()
        }
    };
    // Drive *document* updates (the "Edit DID" case), which rotate the update
    // key — the exact path that burned a key index on every failed publish.
    let update = |label: &str| {
        let did = did.clone();
        let client = &client;
        let body = UpdateDidWebvhBody {
            document: Some(serde_json::json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#key-0"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": "z6MkExternalPubForTest",
                }],
            })),
            label: Some(label.into()),
            ..Default::default()
        };
        async move { client.update_did_webvh_by_did(&did, body).await }
    };

    // A first update lands normally and confirms a published version.
    update("u1").await.expect("first update succeeds");
    let after_u1 = confirmed(&did).await;
    assert!(
        after_u1.is_some(),
        "a successful update records a confirmed-published version"
    );

    // Fail the next publish. The update builds a new version locally, but the
    // host rejects it — so the confirmed marker must NOT advance.
    mock.fail_next_publishes(1);
    assert!(
        update("u2-fails").await.is_err(),
        "a publish failure surfaces as an error, not a silent success"
    );
    assert_eq!(
        confirmed(&did).await,
        after_u1,
        "a failed publish must not advance the confirmed-published marker \
         (that divergence is what the reconcile heals)"
    );

    // The DID is diverged (local ahead of host) but not wedged: the next update
    // reconciles the pending publish and succeeds, advancing the marker.
    update("u3-recovers")
        .await
        .expect("the next update self-recovers instead of looping");
    assert_ne!(
        confirmed(&did).await,
        after_u1,
        "recovery re-publishes the pending log and advances past the pre-failure version"
    );

    mock.shutdown().await;
}

/// The same self-recovery, but for a caller that sends `expectedVersionId`.
///
/// The test above passes `None`, which is why the wedge it is meant to prevent
/// survived anyway. A real client — the webvh admin UI — reads the DID from the
/// **host** and pins that version as its optimistic-concurrency precondition. A
/// failed publish leaves the local head ahead, so the caller's expectation no
/// longer matches the local head even though it matches the host exactly.
///
/// Comparing the two naively makes the caller wrong for reading the only thing
/// it can see, and refuses before step 4b can reconcile — so the DID wedges
/// permanently, every retry failing identically. Worse through the consent
/// flow: the refusal comes from the Plan dry-run, and 4b is Execute-only, so
/// the task can never reach the code that would heal it.
///
/// The precondition still has to work. `a_stale_caller_still_conflicts` below
/// pins the other side.
#[tokio::test]
async fn a_caller_pinned_to_the_host_version_recovers_a_failed_publish() {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;
    use vta_sdk::protocols::did_management::update::UpdateDidWebvhBody;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;

    let create = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("create server-managed DID against the stub host");
    let did = create.did;

    let confirmed = |did: &str| {
        let did = did.to_string();
        let ks = mock.ctx.webvh_ks.clone();
        async move {
            vta_service::webvh_store::get_published_version(&ks, &did)
                .await
                .unwrap()
        }
    };
    let update = |label: &str, expected: Option<String>| {
        let did = did.clone();
        let client = &client;
        let body = UpdateDidWebvhBody {
            document: Some(serde_json::json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#key-0"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": "z6MkExternalPubForTest",
                }],
            })),
            label: Some(label.into()),
            expected_version_id: expected,
            ..Default::default()
        };
        async move { client.update_did_webvh_by_did(&did, body).await }
    };

    update("u1", None).await.expect("first update succeeds");
    let host_version = confirmed(&did).await.expect("a landed update confirms");

    // The publish fails: local head advances, the host stays on `host_version`.
    mock.fail_next_publishes(1);
    assert!(
        update("u2-fails", Some(host_version.clone()))
            .await
            .is_err(),
        "a publish failure surfaces as an error"
    );
    assert_eq!(
        confirmed(&did).await.as_deref(),
        Some(host_version.as_str()),
        "a failed publish must not advance the confirmed-published marker"
    );

    // What the admin UI does next: re-read the host (still `host_version`,
    // since the failed publish never landed) and submit pinned to it. This is
    // the call that used to fail forever with `concurrent update`.
    update("u3-recovers", Some(host_version.clone()))
        .await
        .expect("a caller in step with the host must not be refused as stale");
    assert_ne!(
        confirmed(&did).await.as_deref(),
        Some(host_version.as_str()),
        "recovery re-publishes the pending log and advances the host past the failure"
    );

    mock.shutdown().await;
}

/// The precondition still refuses a genuinely stale caller.
///
/// The relaxation above keys on the caller matching the last *confirmed*
/// publish. A caller pinned to a version the host has already moved past
/// matches neither the local head nor the confirmed marker, so it is still a
/// lost update and must still be refused — otherwise the fix for the wedge
/// would have quietly deleted the optimistic-concurrency guarantee.
#[tokio::test]
async fn a_stale_caller_still_conflicts() {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;
    use vta_sdk::protocols::did_management::update::UpdateDidWebvhBody;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;

    let create = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("create server-managed DID against the stub host");
    let did = create.did;

    let confirmed = |did: &str| {
        let did = did.to_string();
        let ks = mock.ctx.webvh_ks.clone();
        async move {
            vta_service::webvh_store::get_published_version(&ks, &did)
                .await
                .unwrap()
        }
    };
    let update = |label: &str, expected: Option<String>| {
        let did = did.clone();
        let client = &client;
        let body = UpdateDidWebvhBody {
            document: Some(serde_json::json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#key-0"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": "z6MkExternalPubForTest",
                }],
            })),
            label: Some(label.into()),
            expected_version_id: expected,
            ..Default::default()
        };
        async move { client.update_did_webvh_by_did(&did, body).await }
    };

    update("u1", None).await.expect("first update succeeds");
    let stale = confirmed(&did).await.expect("a landed update confirms");

    // Somebody else updates the DID; both the host and the local head move on,
    // so `stale` is now genuinely behind rather than merely unpublished.
    update("u2-by-someone-else", None)
        .await
        .expect("second update succeeds");
    assert_ne!(
        confirmed(&did).await.as_deref(),
        Some(stale.as_str()),
        "the host really did move past the version our caller is pinned to"
    );

    let err = update("u3-stale", Some(stale.clone()))
        .await
        .expect_err("a caller pinned behind the host must still conflict");
    let msg = format!("{err:?}");
    assert!(
        msg.contains(&stale),
        "the refusal should name the stale version the caller sent: {msg}"
    );

    mock.shutdown().await;
}

/// VTI-B078: a publish lands but the marker write after it is lost, so the
/// local marker still names the version a stale caller is pinned to, and the
/// marker rule alone would excuse it. The host's own head (`did/info`) shows
/// the caller is behind: it is refused, and the marker is healed.
#[tokio::test]
async fn a_publish_whose_marker_write_was_lost_still_refuses_a_stale_caller() {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;
    use vta_sdk::protocols::did_management::update::UpdateDidWebvhBody;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;

    let create = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("create server-managed DID against the stub host");
    let did = create.did;

    let confirmed = |did: &str| {
        let did = did.to_string();
        let ks = mock.ctx.webvh_ks.clone();
        async move {
            vta_service::webvh_store::get_published_version(&ks, &did)
                .await
                .unwrap()
        }
    };
    let update = |label: &str, expected: Option<String>| {
        let did = did.clone();
        let client = &client;
        let body = UpdateDidWebvhBody {
            document: Some(serde_json::json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#key-0"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": "z6MkExternalPubForTest",
                }],
            })),
            label: Some(label.into()),
            expected_version_id: expected,
            ..Default::default()
        };
        async move { client.update_did_webvh_by_did(&did, body).await }
    };

    update("u1", None).await.expect("first update succeeds");
    let stale = confirmed(&did).await.expect("a landed update confirms");

    // Somebody else updates the DID; both the host and the local head move on,
    // so `stale` is now genuinely behind rather than merely unpublished.
    update("u2-by-someone-else", None)
        .await
        .expect("second update succeeds");
    assert_ne!(
        confirmed(&did).await.as_deref(),
        Some(stale.as_str()),
        "the host really did move past the version our caller is pinned to"
    );

    let landed = confirmed(&did).await.expect("the second update confirmed");

    // The marker write after that publish is lost: the marker still names the
    // version the caller is pinned to, though the host serves `landed`.
    vta_service::webvh_store::set_published_version(&mock.ctx.webvh_ks, &did, &stale)
        .await
        .unwrap();

    let err = update("u3-stale", Some(stale.clone()))
        .await
        .expect_err("the host serves a later version, so the caller is stale (VTI-B078)");
    assert!(
        format!("{err:?}").contains(&stale),
        "the refusal names the stale version the caller sent: {err:?}"
    );
    assert_eq!(
        confirmed(&did).await.as_deref(),
        Some(landed.as_str()),
        "the lost marker is healed from the host's head"
    );

    mock.shutdown().await;
}

/// Backward-recovery: a DID whose signing-key handle was superseded out of the
/// active prefix (the state a pre-#730 failed-publish loop left) still updates,
/// because the resolver re-derives the committed key from the seed.
///
/// Without the recovery fallback this is the permanent wedge: the key the
/// current entry requires is invisible to `find_handle_by_hash`, so every
/// update fails at signing and loops.
#[tokio::test]
async fn a_superseded_signing_key_is_recovered_from_the_seed() {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;
    use vta_sdk::protocols::did_management::update::UpdateDidWebvhBody;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;

    let create = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("create server-managed DID");
    let did = create.did.clone();
    let scid = create.scid.clone();

    let doc_update = |label: &str| {
        let did = did.clone();
        let client = &client;
        let body = UpdateDidWebvhBody {
            document: Some(serde_json::json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#key-0"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": "z6MkExternalPubForTest",
                }],
            })),
            label: Some(label.into()),
            ..Default::default()
        };
        async move { client.update_did_webvh_by_did(&did, body).await }
    };

    // v2: a document update rotates the update key; v2's handle is now active.
    let v2 = doc_update("v2")
        .await
        .expect("first document update succeeds");

    // Corrupt: move v2's key handles to `superseded:` — the exact state a
    // failed-publish loop leaves the key the next update must sign with.
    mock.corrupt_supersede_keys(&scid, &v2.new_version_id).await;

    // The next update must still succeed: the resolver can't find v2's handle
    // in the active prefix, so it re-derives the key from the seed.
    doc_update("v3-after-corruption")
        .await
        .expect("update recovers by re-deriving the superseded signing key from the seed");

    mock.shutdown().await;
}

/// Response-conformance coverage for the webvh family, against the stub host.
///
/// These tasks are not covered by the lib-level `response_coverage` module for
/// a reason worth stating: **every one of them either reaches a hosting server
/// or requires a DID that is already hosted.** `agent-name/*` looks local — the
/// names are local records — but each refuses a serverless DID ("agent names
/// require a hosted DID"), and a DID seeded straight into the keyspace *is*
/// serverless. So the whole family needs a real mint against a host, which is
/// exactly what `MockVta::start_with_webvh_host` provides.
///
/// The assertions here are deliberately thin. The response-conformance layer
/// validates every response these provoke against its published schema, so a
/// drift shows up as a `500` and fails the call, not as a weak assertion here.
///
/// Runs on the default libtest stack (~2 MiB) on purpose. This body boots an
/// in-process VTA and drives a whole family through the dispatch spine, so it
/// exercises the heaviest handler futures the VTA has. It used to need a
/// hand-spawned 32 MiB thread because `dispatch_typed` awaited every handler
/// inline, sizing one dispatch future to the sum-shaped worst case of the whole
/// table — so it overflowed whenever a heavy arm (`audit/verify`, then a
/// `rooms/keys/*` pair) was added. `dispatch_typed` now `Box::pin`s every arm,
/// keeping that frame pointer-sized, so the default stack is enough. Kept here
/// as the regression guard: unbox the seam and this overflows again.
#[tokio::test]
async fn webvh_family_response_shapes() {
    webvh_family_response_shapes_inner().await;
}

async fn webvh_family_response_shapes_inner() {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x12, "admin", vec![]).await;

    // A real mint: everything below needs a *hosted* DID, not a seeded record.
    let minted = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("mint against the stub host");
    let did = minted.did;

    // ── server surface ────────────────────────────────────────────────────
    client.list_webvh_servers().await.expect("servers/list");
    // Both used to be REST-only; they now read the host's `me/domains` and
    // paged `did/list` Trust Tasks, so the answers are the host's, not blanks.
    let domains = client
        .list_webvh_server_domains(MockVta::WEBVH_SERVER_ID)
        .await
        .expect("servers/domains");
    assert_eq!(domains.default.as_deref(), Some("webvh-host.test"));
    assert_eq!(domains.domains.len(), 1);
    assert!(domains.domains[0].default_domain);
    assert_eq!(domains.domains[0].status, "active");
    assert_eq!(
        domains.domains[0].created_at.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
    let report = client
        .reconcile_webvh_server_dids(MockVta::WEBVH_SERVER_ID)
        .await
        .expect("servers/reconcile");
    assert_eq!(
        report
            .host_only
            .iter()
            .map(|d| d.slot_id.as_str())
            .collect::<Vec<_>>(),
        ["cov-orphan-slot"],
        "the host's slot with no local record is host-only"
    );
    assert!(
        report.agent_only.iter().any(|d| d.did == did),
        "the minted DID, absent from the host's listing, is agent-only"
    );

    // ── agent names ───────────────────────────────────────────────────────
    // Ordered as an operator would: claim, read back, disable, re-enable, drop.
    client
        .set_agent_name(&did, "coverage-agent")
        .await
        .expect("agent-name/set");
    client
        .check_agent_name(&did, "coverage-agent")
        .await
        .expect("agent-name/check");
    let names = client
        .list_agent_names(&did)
        .await
        .expect("agent-name/list");
    assert!(
        names.names.iter().any(|n| n.name == "coverage-agent"
            && n.enabled
            && n.created_at
                .as_ref()
                .and_then(|t| t.system_time().duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                == Some(1_767_225_600)),
        "the host's RFC 3339 createdAt is relayed as RFC 3339: {names:?}"
    );
    client
        .disable_agent_name(&did, "coverage-agent")
        .await
        .expect("agent-name/disable");
    client
        .enable_agent_name(&did, "coverage-agent")
        .await
        .expect("agent-name/enable");
    client
        .remove_agent_name(&did, "coverage-agent")
        .await
        .expect("agent-name/remove");

    // ── passkey verification methods ──────────────────────────────────────
    // Same constraint as agent names, for a different reason: these refuse a
    // DID that is not **VTA-managed**, so the fixture's own `did:key` signing
    // identity does not qualify and a minted one does. Dispatched raw because
    // `VtaClient` exposes no method for this family.
    client
        .dispatch_trust_task(
            vta_sdk::trust_tasks::TASK_PASSKEY_VMS_LIST_0_1,
            serde_json::json!({ "did": did }),
            30,
        )
        .await
        .expect("passkey-vms/list");
    // `enroll-challenge` needs `public_url`, not a WebAuthn relying party as
    // first assumed: the RP is *derived* from the VTA's public origin
    // (`require_public_url` → `build_webauthn`), and this fixture leaves it
    // unset, so the task answers `unavailable`. Setting the origin is the whole
    // prerequisite.
    {
        let mut cfg = mock.ctx.config.write().await;
        cfg.public_url = Some("https://vta.test".into());
    }
    let challenge = client
        .dispatch_trust_task(
            vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2,
            serde_json::json!({ "did": did, "label": "coverage-key" }),
            30,
        )
        .await
        .expect("passkey-vms/enroll-challenge/0.2");
    // 0.2 states the VTA's conveyance: `[webauthn.attestation] passkey_vm`,
    // `direct` by default.
    assert_eq!(
        challenge["attestation"], "direct",
        "the 0.2 challenge carries the default conveyance: {challenge}"
    );

    // `enroll-submit` runs full WebAuthn verification, so the attestation has
    // to be real — `SoftAuthenticator` is an authenticator in software rather
    // than a hand-written fixture, and the challenge, RP-ID hash, flags and
    // credential key all have to line up or `finish_passkey_registration`
    // refuses. The RP id is the `public_url`'s domain and the origin is the URL
    // itself, which is what `build_webauthn` derives.
    let authenticator = vta_test_support::SoftAuthenticator::new(0x60);
    let registration = authenticator.register(
        "vta.test",
        "https://vta.test",
        challenge["challenge"].as_str().expect("a challenge"),
    );
    client
        .dispatch_trust_task(
            vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2,
            serde_json::json!({
                "did": did,
                "ceremonyId": challenge["ceremonyId"].as_str().expect("a ceremony id"),
                "credentialId": registration.credential_id,
                "publicKeyMultibase": registration.public_key_multibase,
                "coseAlgorithm": registration.cose_algorithm,
                "attestationObject": registration.attestation_object,
                "clientDataJSON": registration.client_data_json,
                "authenticatorData": registration.authenticator_data,
            }),
            30,
        )
        .await
        .expect("passkey-vms/enroll-submit");

    // An older wallet on enroll-challenge 0.1 still enrols: its response has
    // no member for the conveyance (0.1's schema is closed), so none is sent,
    // and the attestation it chooses — the soft authenticator's is `none` — is
    // verified and accepted whatever the VTA would have asked for.
    let old_challenge = client
        .dispatch_trust_task(
            vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_1,
            serde_json::json!({ "did": did, "label": "older-wallet-key" }),
            30,
        )
        .await
        .expect("passkey-vms/enroll-challenge/0.1");
    assert!(
        old_challenge.get("attestation").is_none(),
        "a 0.1 response carries no conveyance: {old_challenge}"
    );
    let old_registration = vta_test_support::SoftAuthenticator::new(0x61).register(
        "vta.test",
        "https://vta.test",
        old_challenge["challenge"].as_str().expect("a challenge"),
    );
    client
        .dispatch_trust_task(
            vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2,
            serde_json::json!({
                "did": did,
                "ceremonyId": old_challenge["ceremonyId"].as_str().expect("a ceremony id"),
                "credentialId": old_registration.credential_id,
                "publicKeyMultibase": old_registration.public_key_multibase,
                "coseAlgorithm": old_registration.cose_algorithm,
                "attestationObject": old_registration.attestation_object,
                "clientDataJSON": old_registration.client_data_json,
                "authenticatorData": old_registration.authenticator_data,
            }),
            30,
        )
        .await
        .expect("an older wallet's enrolment is accepted");

    // An operator who sets the conveyance to `none` gets `none` stated.
    {
        let mut cfg = mock.ctx.config.write().await;
        // Read as the TOML value an operator writes, not built from a type
        // this crate does not depend on.
        cfg.webauthn.attestation.passkey_vm =
            serde_json::from_value(serde_json::json!("none")).expect("a conveyance");
    }
    let quiet = client
        .dispatch_trust_task(
            vta_sdk::trust_tasks::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2,
            serde_json::json!({ "did": did }),
            30,
        )
        .await
        .expect("passkey-vms/enroll-challenge/0.2 with conveyance none");
    assert_eq!(
        quiet["attestation"], "none",
        "the configured conveyance is stated: {quiet}"
    );

    // And now `revoke` has something to remove. It refuses a fragment the
    // document does not carry (`fragmentNotFound`), so this is only reachable
    // once a VM has really been enrolled — the fragment is derived from the
    // credential id the same way the enrolment derived it.
    let fragment = {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
        use sha2::{Digest, Sha256};
        let cred = B64URL
            .decode(&registration.credential_id)
            .expect("the credential id round-trips");
        format!("passkey-{}", B64URL.encode(Sha256::digest(&cred)))
    };
    client
        .dispatch_trust_task(
            vta_sdk::trust_tasks::TASK_PASSKEY_VMS_REVOKE_0_1,
            serde_json::json!({ "did": did, "fragment": fragment }),
            30,
        )
        .await
        .expect("passkey-vms/revoke");

    // ── server slot maintenance ───────────────────────────────────────────
    // A slot the host holds with no local record behind it. `reconcile` above
    // reports these; `retire-orphan` is how an operator clears one, so covering
    // them together follows the operator's actual sequence.
    client
        .retire_orphan_slot(
            &vta_sdk::protocols::did_management::servers::RetireOrphanSlotBody {
                server_id: MockVta::WEBVH_SERVER_ID.into(),
                // A slot this VTA has no record of — which is what "orphan"
                // means. The minted DID's own slot is deliberately not used:
                // the task refuses it, and correctly, pointing the caller at
                // `webvh/dids/delete` for a slot it still controls.
                slot_id: "cov-orphan-slot".into(),
                // `None`: the caller retires the slot on the strength of the
                // reconcile report alone. Setting it asserts "I believe this
                // slot serves <did>", which turns a stale report into a
                // refusal rather than a surprise — a guard worth its own test,
                // not worth spending the happy path on.
                expected_did: None,
                reason: Some("coverage".into()),
            },
        )
        .await
        .expect("servers/retire-orphan");

    // ── promoting a serverless DID ────────────────────────────────────────
    // `dids/register-with-server` is the one webvh path that cannot be reached
    // from the DID above: it refuses anything already server-managed, so it
    // needs a *second* DID minted the other way — `url` set, `server_id`
    // unset, which is what puts `"serverless"` on the record. That mint also
    // writes the local `did.jsonl` the register pushes; a hand-seeded record
    // would satisfy the serverless check and then fail at `LogMissing`, which
    // is the reject arm, not the shape this is here for.
    let serverless = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: None,
            url: Some(vta_test_support::STUB_WEBVH_DID_URL.into()),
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
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("mint a serverless DID");
    let promoted = client
        .register_did_with_server(&serverless.did, MockVta::WEBVH_SERVER_ID, false, None)
        .await
        .expect("dids/register-with-server");
    assert_eq!(promoted.server_id, MockVta::WEBVH_SERVER_ID);

    // ── the DID itself ────────────────────────────────────────────────────
    // Rotate before delete: a rotation on a deleted DID has nothing to rotate,
    // and delete is terminal.
    client
        .rotate_did_webvh_keys_by_did(&did, Default::default())
        .await
        .expect("dids/rotate-keys");
    client.delete_did_webvh(&did).await.expect("dids/delete");

    // Last: removing the server registration invalidates every path above it,
    // so an operator does this once nothing depends on it.
    client
        .remove_webvh_server(MockVta::WEBVH_SERVER_ID)
        .await
        .expect("servers/remove");

    mock.shutdown().await;
}

/// The `consent/*` family, driven as the ceremony it is: bind an approver, ask,
/// decide, read back, withdraw.
///
/// The order is the point. `consent/request` is default-deny and resolves an
/// approver for the (platform, context) before it will mint anything, so
/// `approver-set` is not setup for this test — it is the step that makes the
/// rest of the family reachable at all. Running the six in isolation would
/// prove six shapes; running them in sequence proves the gate.
#[tokio::test]
async fn consent_family_response_shapes() {
    use vta_sdk::protocols::consent_management::ConsentRequestBody;

    const PLATFORM: &str = "signal";
    const CONTEXT: &str = "ctx1";
    // base64url, ≥128 bits per the schema's `minLength` 16.
    const CHALLENGE: &str = "Y29uc2VudC1jb3ZlcmFnZS0xMjhi";

    let mock = MockVta::start().await;
    // One context, not the unrestricted admin: `consent/request` falls back to
    // `default_context()` when the caller sends no `contextHint`, and that
    // returns `Some` only for a caller with *exactly* one allowed context. An
    // admin minted with `vec![]` has unrestricted access and no default, so the
    // fallback this test exercises would be dead.
    let client = signing_client(&mock, 0x20, "admin", vec![CONTEXT.to_string()]).await;
    // The operator is the caller: `consent/decision` treats the requester and
    // the approver as one when they are the same DID (bridge-attested), and the
    // caller's DID is now derived from its signing seed rather than named.
    let operator = mock
        .ctx
        .mint_signing_identity(0x20, "admin", vec![CONTEXT.to_string()], mock.vta_did())
        .await
        .0
        .client_did;
    let operator = operator.as_str();

    let subject = serde_json::json!({
        "platform": PLATFORM,
        "conversationRef": "sig-cov-1a2b3c4d",
        "kind": "group",
        "agent": "did:key:z6MkConsentAgent",
    });

    // ── the approver must exist before anything can be asked ──────────────
    client
        .consent_approver_set(PLATFORM, CONTEXT, operator, Some("bridge-relay"), None)
        .await
        .expect("consent/approver-set");
    let listed = client
        .consent_approver_list(Some(PLATFORM), Some(CONTEXT))
        .await
        .expect("consent/approver-list");
    assert_eq!(
        listed["approvers"].as_array().map(Vec::len),
        Some(1),
        "the binding just written must come back through the filter that names it"
    );

    // ── ask ───────────────────────────────────────────────────────────────
    // No `contextHint`: the approver resolves through `default_context()`.
    let asked = client
        .consent_request(&ConsentRequestBody {
            subject: subject.clone(),
            scope: "converse".into(),
            challenge: CHALLENGE.into(),
            display_hint: Some("Signal group 'Coverage'".into()),
            first_message_digest: None,
            context_hint: None,
        })
        .await
        .expect("consent/request");
    assert_eq!(asked["status"], "accepted");
    assert_eq!(
        asked["requestId"], CHALLENGE,
        "the request id a bridge correlates on is the challenge it sent"
    );

    // ── decide ────────────────────────────────────────────────────────────
    let decided = client
        .consent_decision(
            subject.clone(),
            "allow",
            Some("converse"),
            Some(CHALLENGE),
            None,
        )
        .await
        .expect("consent/decision");
    assert_eq!(decided["status"], "recorded");

    // Asking again now short-circuits on the live grant rather than minting a
    // second pending consent — the branch that stops a bridge re-prompting an
    // operator who has already answered.
    let again = client
        .consent_request(&ConsentRequestBody {
            subject: subject.clone(),
            scope: "converse".into(),
            challenge: "Y29uc2VudC1jb3ZlcmFnZS1hZ2Fpbg".into(),
            display_hint: None,
            first_message_digest: None,
            context_hint: None,
        })
        .await
        .expect("consent/request (already decided)");
    assert_eq!(again["requestId"], "existing-grant");

    // ── read back ─────────────────────────────────────────────────────────
    let grants = client
        .consent_list(None, Some(PLATFORM), None)
        .await
        .expect("consent/list");
    assert_eq!(grants["grants"].as_array().map(Vec::len), Some(1));

    // ── withdraw, and prove it took ───────────────────────────────────────
    client
        .consent_revoke(subject.clone(), Some("coverage"))
        .await
        .expect("consent/revoke");
    let after = client
        .consent_list(None, Some(PLATFORM), None)
        .await
        .expect("consent/list after revoke");
    assert_eq!(
        after["grants"].as_array().map(Vec::len),
        Some(0),
        "revoke must return the subject to default-deny, not merely report success"
    );

    // Revoking again is `notFound` as a *status*, not a reject: the published
    // response schema declares the value, and the post-condition the caller
    // asked for already holds.
    let twice = client
        .consent_revoke(subject, None)
        .await
        .expect("consent/revoke is idempotent");
    assert_eq!(twice["status"], "notFound");

    mock.shutdown().await;
}

/// Dispatch one Trust Task over the REST binding, without `VtaClient`.
///
/// Used only by [`services_write_paths_against_a_hosted_vta_did`], and only
/// after it repoints `vta_did`. That test hands the agent a `did:webvh` at
/// runtime, and the agent's *response-signing* identity does not follow:
/// its live own key ids (`AppState::own_keys`) are set at boot (`server.rs` computes `{vta_did}#key-0`
/// there, and `config_registry_round_trips_and_identity_stays_read_only`
/// records that identity is read-only through config, so no live VTA reaches
/// this state). The mock therefore answers signed as its `did:key` while
/// claiming to be the hosted DID, and `VtaClient` — which verifies a reply's
/// proof and binds the proven signer to the agent it is addressing
/// (OpenVTC/verifiable-trust-infrastructure#1341) — refuses every answer.
/// Correctly: that is the check working.
///
/// Booting the mock with the hosted identity would fix the signer and not the
/// verification. `did:webvh:…:webvh-host.test` is minted against
/// [`StubWebvhHost`], which publishes nothing and answers on loopback under a
/// domain that resolves nowhere — so a reply signed as that DID is
/// unverifiable by *any* client, in this process or another. There is no
/// arrangement of this fixture in which a verifying client accepts an answer
/// from a stub-hosted DID.
///
/// The subject here is the agent's `services/*` write paths, so the request
/// goes direct: the same signed document `VtaClient` builds
/// (`trust_task_sign::build_signed` is the code path behind
/// `signed_task_document`), to the same `/trust-tasks` route, with the same
/// bearer token. Everything server-side is unchanged — §7.2 admission, the
/// dispatch spine, the handlers, the response proof. Only the client-side
/// verification of the reply is out of the picture, and it is not what this
/// test is about.
async fn post_trust_task(
    mock: &MockVta,
    identity: &vta_sdk::client::ClientIdentity,
    token: &str,
    type_uri: &str,
    payload: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let body = vta_sdk::trust_task_sign::build_signed(
        type_uri,
        payload,
        &identity.client_did,
        &identity.private_key_multibase,
        &identity.vta_did,
    )
    .await
    .map_err(|e| format!("build a signed {type_uri}: {e}"))?;

    let resp = reqwest::Client::new()
        .post(format!("{}/trust-tasks", mock.base_url()))
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("POST {type_uri}: {e}"))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("{type_uri} answered {status}: {text}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("{type_uri} reply is not JSON: {e} ({text})"))
}

/// A backup export requested over HTTPS is refused through the full inbound
/// spine: the sealing password would exist in plaintext wherever TLS
/// terminates. The end-to-end path, which runs the export, is covered by
/// `trust_tasks::backup::tests`.
#[tokio::test]
async fn backup_export_over_https_is_refused() {
    let mock = MockVta::start().await;
    // Empty contexts == super-admin, which backup export requires.
    let (identity, token) = mock
        .ctx
        .mint_signing_identity(0x51, "admin", vec![], mock.vta_did())
        .await;

    let reply = post_trust_task(
        &mock,
        &identity,
        &token,
        vta_sdk::trust_tasks::TASK_BACKUP_INITIATE_EXPORT_1_1,
        serde_json::json!({
            "algorithm": "chunkedTrustTask",
            "includeAudit": false,
            // >= 15 chars: the schema's minLength floor for the KDF password.
            "password": "dispatch-seam-guard-pw",
        }),
    )
    .await;
    let text = match &reply {
        Ok(v) => v.to_string(),
        Err(e) => e.to_string(),
    };
    assert!(
        reply
            .as_ref()
            .map_or(true, |v| v["payload"]["descriptor"].is_null()),
        "no bundle over HTTPS: {text}"
    );
    assert!(text.contains("hop-by-hop"), "{text}");
}

/// The `services/*` write paths, against a VTA whose own DID is hosted.
///
/// These were the last uncovered block with a shared cause. `services/enable`
/// and its siblings publish a new WebVH LogEntry for the VTA's *own* DID, so
/// `load_vta_doc_state` needs a record and a log for it — and the ordinary test
/// fixture's `vta_did` is a self-resolving `did:key`, which has neither. No
/// amount of test-writing reaches them from there; the fixture is the blocker.
///
/// Minting one against the stub host and pointing `vta_did` at it is what
/// unlocks the whole family, which is why this is one test rather than five.
///
/// Runs on the default libtest stack (~2 MiB) on purpose. This body boots an
/// entire in-process VTA and drives the whole write family — `services/enable`
/// and siblings, which fan out to four operations each — through the dispatch
/// spine, so it exercises some of the heaviest handler futures the VTA has. It
/// used to need a hand-spawned 32 MiB thread (`RUST_MIN_STACK=16777216` was how
/// it was diagnosed) because `dispatch_typed` awaited every handler inline,
/// sizing one dispatch future to the sum-shaped worst case of the table — so it
/// overflowed the first time a heavy arm (a `rooms/keys/*` pair) was added.
/// `dispatch_typed` now `Box::pin`s every arm, keeping that frame pointer-sized,
/// so the default stack is enough. Kept here as the regression guard: unbox the
/// seam and this overflows again.
#[tokio::test]
async fn services_write_paths_against_a_hosted_vta_did() {
    services_write_paths_against_a_hosted_vta_did_inner().await;
}

async fn services_write_paths_against_a_hosted_vta_did_inner() {
    use vta_sdk::client::{CreateDidWebvhRequest, VtaClient};
    use vta_sdk::protocols::did_management::create::WebvhPathMode;

    let mock = MockVta::start_with_webvh_host().await;
    let client: VtaClient = mock.signing_client(0x40, "admin", vec![]).await;

    // A real hosted DID, with the record and log the preconditions read.
    let minted = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("mint a hosted DID for the VTA itself");
    let did = minted.did.clone();

    // Point the VTA at it. `services/*` mutate *this* DID's document, so the
    // one under test has to be the one the VTA calls its own.
    mock.ctx.adopt_vta_did(&did).await;

    // And re-address the caller. The VTA's identity just changed, and a
    // document's `recipient` has to name the consumer it is sent to — SPEC §7.2
    // item 5 rejects one that does not. Reusing the old client would fail on
    // `wrongRecipient` before reaching anything this test is about.
    //
    // From here the dispatches go over the REST binding directly rather than
    // through `VtaClient`; `post_trust_task` records why.
    let (identity, token) = mock
        .ctx
        .mint_signing_identity(0x40, "admin", vec![], &did)
        .await;

    // REST throughout: it is the transport with no live handshake, so these
    // exercise the publish path rather than a service-liveness probe.
    //
    // `enable` first, and it is doing real work: the freshly minted DID's
    // document advertises no REST service, while the fixture's config says REST
    // is on. Reconciling that disagreement is what enable is for — and until
    // this change it refused to, leaving the state unmanageable.
    post_trust_task(
        &mock,
        &identity,
        &token,
        vta_sdk::trust_tasks::TASK_SERVICES_ENABLE_1_1,
        serde_json::json!({ "service": "rest", "config": { "url": "https://vta.test" } }),
    )
    .await
    .expect("services/enable");

    post_trust_task(
        &mock,
        &identity,
        &token,
        vta_sdk::trust_tasks::TASK_SERVICES_UPDATE_1_2,
        serde_json::json!({ "service": "rest", "config": { "url": "https://vta.test/moved" } }),
    )
    .await
    .expect("services/update");

    post_trust_task(
        &mock,
        &identity,
        &token,
        vta_sdk::trust_tasks::TASK_SERVICES_DISABLE_1_1,
        serde_json::json!({ "service": "rest" }),
    )
    .await
    .expect("services/disable");

    post_trust_task(
        &mock,
        &identity,
        &token,
        vta_sdk::trust_tasks::TASK_SERVICES_ROLLBACK_1_2,
        serde_json::json!({ "service": "rest" }),
    )
    .await
    .expect("services/rollback");

    // `passkey-vms/revoke` is *not* here, and the reason is worth recording:
    // it refuses a fragment that is not on the document
    // (`vta/passkey-vms/revoke:fragmentNotFound`), so covering it needs a VM
    // that was really enrolled — which needs a real authenticator attestation
    // over `enroll-challenge`'s nonce. That is a soft-authenticator harness,
    // not a fixture tweak, and it is the same blocker as `enroll-submit`.

    mock.shutdown().await;
}

/// DIDComm enable publishes the service change and marks the reply as a
/// reply-safe restart. The test uses `force` only to bypass the live mediator
/// steps; resolver step 1 still runs against a DIDComm-shaped mediator
/// document, so this exercises the real enable operation and dispatch spine.
#[tokio::test]
async fn didcomm_enable_response_requests_reply_safe_restart() {
    use vta_sdk::client::{CreateDidWebvhRequest, VtaClient};
    use vta_sdk::protocols::did_management::create::WebvhPathMode;

    let mut mock = MockVta::start_with_webvh_host().await;
    mock.ctx.config.write().await.services.didcomm = false;
    let client: VtaClient = mock.signing_client(0x41, "admin", vec![]).await;

    let minted = client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: "ctx1".into(),
            server_id: Some(MockVta::WEBVH_SERVER_ID.into()),
            url: None,
            path: None,
            path_mode: Some(WebvhPathMode::AutoAssign),
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("mint a hosted DID for the VTA itself");
    mock.ctx.adopt_vta_did(&minted.did).await;

    // Reuse the stub host DID as a resolver-only mediator document. `force`
    // skips the live connection steps, but enable_didcomm still requires the
    // mediator DID to resolve and expose DIDCommMessaging + keyAgreement.
    let mediator_did = "did:webvh:mediator-scid:mediator.test";
    let (_, mediator_key) = vta_test_support::did_for_seed(0x5E);
    let mediator_key = mediator_key.rsplit('#').next().unwrap_or_default();
    let mediator_doc = serde_json::json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": mediator_did,
        "verificationMethod": [{
            "id": format!("{mediator_did}#key-0"),
            "type": "Multikey",
            "controller": mediator_did,
            "publicKeyMultibase": mediator_key
        }],
        "authentication": [format!("{mediator_did}#key-0")],
        "keyAgreement": [format!("{mediator_did}#key-0")],
        "service": [{
            "id": format!("{mediator_did}#didcomm"),
            "type": "DIDCommMessaging",
            "serviceEndpoint": "https://mediator.test"
        }]
    });
    let mediator_doc: affinidi_tdk::did_common::Document =
        serde_json::from_value(mediator_doc).expect("mediator DID document");
    mock.ctx
        .state
        .did_resolver
        .as_mut()
        .expect("mock resolver")
        .add_did_document(mediator_did, mediator_doc)
        .await;

    let (identity, token) = mock
        .ctx
        .mint_signing_identity(0x42, "admin", vec![], &minted.did)
        .await;
    let reply = post_trust_task(
        &mock,
        &identity,
        &token,
        vta_sdk::trust_tasks::TASK_SERVICES_ENABLE_1_1,
        serde_json::json!({
            "service": "didcomm",
            "config": {
                "mediatorDid": mediator_did,
                "force": true
            }
        }),
    )
    .await
    .expect("DIDComm enable response");

    assert_eq!(
        reply["payload"]["result"]["ext"]["org.openvtc"]["restarting"], true,
        "DIDComm enable must tell the client to wait for the restarted listener: {reply}"
    );

    mock.shutdown().await;
}

// ── `webvh/dids/delete` and the copy of the log on the host ─────────────────
//
// VTI R2.1 (Remote-First): no local commit before the remote effect. A DID's
// local record holds the only credentials that can delete its published log on
// the hosting server, so a deletion that drops the record without reaching the
// host leaves a live log nobody can update or remove.

async fn mint_did(client: &VtaClient, hosted: bool) -> String {
    mint_did_in(client, "ctx1", hosted).await
}

async fn mint_did_in(client: &VtaClient, context_id: &str, hosted: bool) -> String {
    use vta_sdk::client::CreateDidWebvhRequest;
    use vta_sdk::protocols::did_management::create::WebvhPathMode;

    let (server_id, url, path_mode) = if hosted {
        (
            Some(MockVta::WEBVH_SERVER_ID.into()),
            None,
            Some(WebvhPathMode::AutoAssign),
        )
    } else {
        (
            None,
            Some(vta_test_support::STUB_WEBVH_DID_URL.into()),
            None,
        )
    };
    client
        .create_did_webvh(CreateDidWebvhRequest {
            context_id: context_id.into(),
            server_id,
            url,
            path: None,
            path_mode,
            domain: None,
            label: None,
            portable: false,
            add_mediator_service: false,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: 0,
            did_document: None,
            did_log: None,
            set_primary: false,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: Default::default(),
        })
        .await
        .expect("mint a did:webvh")
        .did
}

/// Deleting a context takes the DIDs in its **subtree** off the hosting
/// server, not merely out of the local keyspace.
///
/// The regression this holds: the cascade used to drop each DID's local
/// record directly (`webvh_store::delete_did` + its log key) and never call
/// the host. The context vanished, the operator was told it was deleted, and
/// the DID in the sub-context carried on resolving from its host for everyone
/// else. `webvh_host_deletes()` is the only witness that distinguishes the two
/// outcomes — a local-record assertion passes either way, which is exactly why
/// the defect survived.
#[tokio::test]
async fn deleting_a_context_deletes_its_subtree_dids_on_the_hosting_server() {
    use vta_sdk::client::CreateContextRequest;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;

    client
        .create_context(CreateContextRequest {
            id: "sub".into(),
            name: "Sub".into(),
            description: None,
            parent: Some("ctx1".into()),
        })
        .await
        .expect("nest a sub-context under ctx1");

    // The DID lives in the *sub*-context, so only a cascade reaches it.
    let did = mint_did_in(&client, "ctx1/sub", true).await;
    assert_eq!(mock.webvh_host_deletes(), 0);

    client
        .delete_context("ctx1", true)
        .await
        .expect("force-delete the whole subtree");

    assert_eq!(
        mock.webvh_host_deletes(),
        1,
        "the host must be asked to delete the sub-context's DID"
    );
    assert!(
        client.get_did_webvh(&did).await.is_err(),
        "the local record goes too"
    );
    assert!(
        client.get_context("ctx1/sub").await.is_err(),
        "the sub-context goes with its parent"
    );

    mock.shutdown().await;
}

/// A DID that some context *outside* the delete set acts as still blocks the
/// deletion, and nothing is destroyed on the way to finding that out.
///
/// The narrow form of the cascade's blocker exemption: it names the contexts
/// going away, rather than switching the check off for the duration. Switching
/// it off would let a context delete strand an unrelated context's identity —
/// the very thing the blocker exists to prevent.
#[tokio::test]
async fn a_context_delete_is_refused_when_an_outside_context_acts_as_one_of_its_dids() {
    use vta_sdk::client::CreateContextRequest;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;

    let did = mint_did_in(&client, "ctx1", true).await;

    // `other` is not under `ctx1`, so it survives the delete and would be left
    // pointing at an identifier that no longer resolves.
    client
        .create_context(CreateContextRequest {
            id: "other".into(),
            name: "Other".into(),
            description: None,
            parent: None,
        })
        .await
        .expect("create a sibling context");
    // Written straight to the store: `contexts/update` and `update-did/1.2`
    // both refuse a DID the context does not hold, but a record written
    // before those checks (or by the offline `vta contexts update --did`) can
    // still point here — and that is the state this blocker exists for.
    let ks = &mock.ctx.contexts_ks;
    let mut other = vta_service::contexts::get_context(ks, "other")
        .await
        .expect("read the sibling context")
        .expect("the sibling context exists");
    other.did = Some(did.clone());
    vta_service::contexts::store_context(ks, &other)
        .await
        .expect("point it at ctx1's DID");

    let err = client
        .delete_context("ctx1", true)
        .await
        .expect_err("must be refused");
    let msg = err.to_string();
    assert!(
        msg.contains("other"),
        "the refusal must name the context: {msg}"
    );

    // Refused before anything was destroyed.
    assert_eq!(mock.webvh_host_deletes(), 0);
    assert!(client.get_did_webvh(&did).await.is_ok(), "the DID survives");
    assert!(
        client.get_context("ctx1").await.is_ok(),
        "the context survives"
    );

    mock.shutdown().await;
}

/// The unchanged path: a hosted DID's delete reaches the host, and the
/// response reports no leftover.
#[tokio::test]
async fn deleting_a_hosted_did_deletes_its_log_on_the_host() {
    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;
    let did = mint_did(&client, true).await;

    let outcome = client
        .delete_did_webvh_with_outcome(&did)
        .await
        .expect("a hosted DID deletes");
    assert!(outcome.deleted);
    assert_eq!(outcome.daemon_cleanup_error, None);
    assert_eq!(mock.webvh_host_deletes(), 1, "the host was asked to delete");
    assert!(client.get_did_webvh(&did).await.is_err(), "record is gone");

    mock.shutdown().await;
}

/// A DID whose hosting server is no longer registered is refused, typed as a
/// conflict, with the commands that fix it, and nothing is touched. The
/// corrective sequence the refusal names then works.
#[tokio::test]
async fn deleting_a_did_whose_server_is_unregistered_is_refused_until_it_is_registered_again() {
    use vta_sdk::client::AddWebvhServerRequest;
    use vta_sdk::error::VtaError;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;
    let did = mint_did(&client, true).await;

    let server_did = client
        .list_webvh_servers()
        .await
        .expect("list servers")
        .servers
        .into_iter()
        .find(|s| s.id == MockVta::WEBVH_SERVER_ID)
        .expect("stub server is registered")
        .did;
    client
        .remove_webvh_server(MockVta::WEBVH_SERVER_ID)
        .await
        .expect("unregister the server");

    let err = client
        .delete_did_webvh_with_outcome(&did)
        .await
        .expect_err("a DID whose server is unregistered must not be deleted");
    let VtaError::Conflict(msg) = &err else {
        panic!("expected a typed Conflict, got {err:?}");
    };
    for needle in [
        "no longer registered".to_string(),
        format!("servers add --id {}", MockVta::WEBVH_SERVER_ID),
        "--local-only".to_string(),
    ] {
        assert!(msg.contains(&needle), "refusal must name `{needle}`: {msg}");
    }
    assert_eq!(mock.webvh_host_deletes(), 0);
    client
        .get_did_webvh(&did)
        .await
        .expect("the local record survives the refusal");

    // The fix the refusal names.
    client
        .add_webvh_server(AddWebvhServerRequest {
            id: MockVta::WEBVH_SERVER_ID.into(),
            did: server_did,
            label: None,
        })
        .await
        .expect("register the server again");
    let outcome = client
        .delete_did_webvh_with_outcome(&did)
        .await
        .expect("deletes once the server is registered");
    assert_eq!(outcome.daemon_cleanup_error, None);
    assert_eq!(mock.webvh_host_deletes(), 1);

    mock.shutdown().await;
}

/// A serverless DID has no host copy, so there is nothing to refuse over.
#[tokio::test]
async fn deleting_a_serverless_did_needs_no_host() {
    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;
    let did = mint_did(&client, false).await;

    let outcome = client
        .delete_did_webvh_with_outcome(&did)
        .await
        .expect("a serverless DID deletes");
    assert!(outcome.deleted);
    assert_eq!(outcome.daemon_cleanup_error, None);
    assert_eq!(mock.webvh_host_deletes(), 0);

    mock.shutdown().await;
}

/// The explicit opt-in (offline `vta did-mgmt dids delete --local-only`):
/// honoured only for an unregistered server, and the result says the host copy
/// remains. Anywhere else it is refused rather than silently ignored.
#[tokio::test]
async fn local_only_is_honoured_only_for_an_unregistered_server_and_says_what_remains() {
    use vta_service::operations::did_webvh::{DeleteDidOptions, WebvhDeps, delete_did_webvh_with};
    use vta_test_support::super_admin_claims;

    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x11, "admin", vec![]).await;
    let hosted = mint_did(&client, true).await;
    let serverless = mint_did(&client, false).await;

    let state = &mock.ctx.state;
    let resolver = state.did_resolver.as_ref().expect("resolver");
    let deps = WebvhDeps::from_app_state(state, resolver);
    let auth = super_admin_claims();
    let vta_did = mock.vta_did().to_string();

    for (did, why) in [(&hosted, "still registered"), (&serverless, "serverless")] {
        let err = delete_did_webvh_with(
            &deps,
            &auth,
            did,
            Some(&vta_did),
            "test",
            DeleteDidOptions::local_only(),
        )
        .await
        .expect_err("local-only must be refused here");
        assert!(
            err.to_string().contains(why),
            "refusal for {did} must say `{why}`: {err}"
        );
    }
    assert_eq!(mock.webvh_host_deletes(), 0);

    client
        .remove_webvh_server(MockVta::WEBVH_SERVER_ID)
        .await
        .expect("unregister the server");
    let outcome = delete_did_webvh_with(
        &deps,
        &auth,
        &hosted,
        Some(&vta_did),
        "test",
        DeleteDidOptions::local_only(),
    )
    .await
    .expect("local-only deletes a DID whose server is unregistered");
    assert!(outcome.deleted);
    let remains = outcome
        .daemon_cleanup_error
        .expect("the result must say the host copy was not deleted");
    assert!(remains.contains(MockVta::WEBVH_SERVER_ID), "{remains}");
    assert_eq!(mock.webvh_host_deletes(), 0);
    assert!(client.get_did_webvh(&hosted).await.is_err());

    mock.shutdown().await;
}

/// The SDK's versioned-memory methods against a running VTA, over the wire
/// (#2115): the payloads `VtaClient` builds are the ones the VTA accepts, and a
/// stale write comes back as the typed conflict.
#[tokio::test]
async fn versioned_memory_round_trips_through_the_client() {
    let mock = MockVta::start().await;
    let client = signing_client(&mock, 41, "application", vec!["agent".into()]).await;

    let put = client
        .memory_put_versioned("agent", "contact/billing", "billing@acme.example", Some(0))
        .await
        .expect("create-only put");
    let v = put["version"].as_u64().expect("a version");
    assert_eq!(put["wasCreated"], true);

    let stale = client
        .memory_put_versioned("agent", "contact/billing", "again", Some(0))
        .await
        .expect_err("create-only over a live item conflicts");
    assert!(
        format!("{stale:?}").contains("versionConflict"),
        "the typed code reaches the client: {stale:?}"
    );

    let mut query = serde_json::Map::new();
    query.insert("prefix".into(), serde_json::json!("contact/"));
    let page = client
        .memory_list_page("agent", query)
        .await
        .expect("list a page");
    assert_eq!(page["items"][0]["value"], "billing@acme.example");
    // At or past the item's version: the refused put above took a counter
    // value too. Versions are opaque and monotonic, not an edit count.
    assert!(page["highWatermark"].as_u64().unwrap() >= v);

    let got = client
        .memory_get("agent", &["contact/billing", "absent"])
        .await
        .expect("get");
    assert_eq!(got["items"][0]["version"], v);
    assert_eq!(got["missing"], serde_json::json!(["absent"]));

    let del = client
        .memory_delete_versioned("agent", "contact/billing", Some(v))
        .await
        .expect("conditional delete");
    assert_eq!(del["existed"], true);

    let mut feed = serde_json::Map::new();
    feed.insert("sinceVersion".into(), serde_json::json!(v));
    let changes = client
        .memory_list_page("agent", feed)
        .await
        .expect("change feed");
    assert_eq!(changes["items"][0]["deleted"], true);
}

/// Self-registration with a DID hosting service this VTA is a stranger to
/// (`did-management/account/*`), through the real `WebvhHostClient` against
/// the stub host, which checks each request against the published schema and
/// signs its answers:
///
/// - `server/info/0.2` asked anonymously (no proof, no issuer), as setup does
///   before the VTA's DID exists, still verified against the host's key;
/// - `account/register/0.2` with an invite, sent over HTTPS only, and `0.1`
///   at a host that answers 0.2 `unsupportedType`;
/// - a wrong invite refused as `admissionRefused` → 403;
/// - `account/renew/0.1` and `account/status/0.1` read into one account record.
#[tokio::test]
async fn self_registration_round_trips_against_stub_host() {
    use vta_service::webvh_host::{AccountAdmission, AccountReferral, WebvhHostClient};
    use vta_test_support::{
        STUB_INVITE_CLAIM_CODE, STUB_INVITE_TOKEN, STUB_INVITE_TOKEN_PRE_0_2,
        STUB_SELF_REGISTRATION_PREFIX, STUB_WEBVH_SERVER_DID,
    };

    let mock = MockVta::start_with_webvh_host().await;
    let resolver = mock
        .ctx
        .state
        .did_resolver
        .as_ref()
        .expect("the mock carries a resolver");
    let client = WebvhHostClient::for_server_offline(
        STUB_WEBVH_SERVER_DID,
        mock.vta_did(),
        resolver,
        &mock.ctx.state.didcomm_bridge,
    )
    .await
    .expect("a client for the stub host");

    let info =
        serde_json::to_value(client.server_info_unsigned().await.expect("server/info")).unwrap();
    assert_eq!(
        info["selfRegistration"][0]["pathPrefixes"][0],
        STUB_SELF_REGISTRATION_PREFIX
    );

    let path = format!("{STUB_SELF_REGISTRATION_PREFIX}/my-vta");
    let invite = AccountAdmission::Invite {
        token: STUB_INVITE_TOKEN.into(),
        claim_code: STUB_INVITE_CLAIM_CODE.into(),
    };
    let referral = AccountReferral {
        via: Some("did:example:community".into()),
        label: Some("spring-onboarding".into()),
    };
    let (slot, account) = client
        .register_account("webvh-host.test", &path, "{}\n", &invite, Some(&referral))
        .await
        .expect("account/register with a valid invite");
    assert_eq!(slot.mnemonic, path);
    assert_eq!(account.role.to_string(), "owner");

    // A host without 0.2 refuses it `unsupportedType`; the same request is
    // asked once at 0.1, which it admits.
    let pre_0_2 = AccountAdmission::Invite {
        token: STUB_INVITE_TOKEN_PRE_0_2.into(),
        claim_code: STUB_INVITE_CLAIM_CODE.into(),
    };
    let (slot, _) = client
        .register_account("webvh-host.test", &path, "{}\n", &pre_0_2, None)
        .await
        .expect("account/register falls back to 0.1");
    assert_eq!(slot.mnemonic, path);

    // A token the schema refuses (under 16 characters) never leaves this VTA.
    let malformed = AccountAdmission::Invite {
        token: "too-short".into(),
        claim_code: STUB_INVITE_CLAIM_CODE.into(),
    };
    let err = client
        .register_account("webvh-host.test", &path, "{}\n", &malformed, None)
        .await
        .expect_err("a malformed invite is refused locally");
    assert!(
        matches!(err, vta_service::error::AppError::Validation(_)),
        "a schema refusal is the caller's input: {err:?}"
    );

    let wrong = AccountAdmission::Invite {
        token: "a-well-formed-but-unknown-token".into(),
        claim_code: STUB_INVITE_CLAIM_CODE.into(),
    };
    let err = client
        .register_account("webvh-host.test", &path, "{}\n", &wrong, None)
        .await
        .expect_err("a wrong invite is refused");
    assert!(
        matches!(err, vta_service::error::AppError::Forbidden(_)),
        "admissionRefused maps to 403: {err:?}"
    );

    let (renewed, changed) = client.renew_account().await.expect("account/renew");
    assert!(!changed);
    let status = client.account_status().await.expect("account/status");
    assert_eq!(
        serde_json::to_value(renewed.state).unwrap(),
        serde_json::to_value(status.state).unwrap()
    );

    mock.shutdown().await;
}

/// The running VTA's side of a self-registered account (`hosting_account`):
/// `refresh` reads `account/status` and renews against the stub host and
/// records what it said; an expiry notice is kept only from the host the VTA
/// registered with.
#[tokio::test]
async fn hosting_account_refresh_and_expiry_notices() {
    use vta_service::hosting_account::{self, HostingAccountRecord};
    use vta_test_support::STUB_WEBVH_SERVER_DID;

    let mock = MockVta::start_with_webvh_host().await;
    let state = &mock.ctx.state;
    let ks = &state.service_state_ks;

    // No record: nothing to renew.
    assert!(matches!(
        hosting_account::refresh(state, true).await,
        Err(vta_service::error::AppError::NotFound(_))
    ));

    hosting_account::store(
        ks,
        &HostingAccountRecord::registered(
            MockVta::WEBVH_SERVER_ID,
            STUB_WEBVH_SERVER_DID,
            "webvh-host.test",
            None,
        ),
    )
    .await
    .unwrap();

    let record = hosting_account::refresh(state, true)
        .await
        .expect("renew against the stub host");
    assert_eq!(record.account.as_ref().unwrap()["state"], "active");
    assert!(record.renewed_at.is_some() && record.last_error.is_none());

    // From anyone but the host: dropped, the record unchanged.
    let kept = hosting_account::receive_notice(
        state,
        "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
        "disabled",
        serde_json::json!({ "state": "disabled" }),
    )
    .await
    .unwrap();
    assert!(!kept);
    assert!(
        hosting_account::load(ks)
            .await
            .unwrap()
            .unwrap()
            .last_notice
            .is_none()
    );

    // From the host: kept.
    let kept = hosting_account::receive_notice(
        state,
        STUB_WEBVH_SERVER_DID,
        "disablePending",
        serde_json::json!({ "state": "warned" }),
    )
    .await
    .unwrap();
    assert!(kept);
    let record = hosting_account::load(ks).await.unwrap().unwrap();
    assert_eq!(record.last_notice.unwrap().stage, "disablePending");
    assert_eq!(record.account.unwrap()["state"], "warned");

    mock.shutdown().await;
}

/// `vta/hosting-account/get/0.1` through the real client: `registered: false`
/// for a VTA that never self-registered; with a record, the record (and with
/// `refresh`, the host's view read through `account/status`).
#[tokio::test]
async fn hosting_account_get_round_trips() {
    use vta_service::hosting_account::{self, HostingAccountRecord};
    use vta_test_support::STUB_WEBVH_SERVER_DID;

    const GET: &str = "https://trusttasks.org/spec/vta/hosting-account/get/0.1";
    let mock = MockVta::start_with_webvh_host().await;
    let client = signing_client(&mock, 0x31, "admin", vec![]).await;

    let none = client
        .dispatch_trust_task(GET, serde_json::json!({}), 10)
        .await
        .expect("get with no account");
    assert_eq!(none["registered"], false);
    assert!(none.get("hosting").is_none());

    hosting_account::store(
        &mock.ctx.state.service_state_ks,
        &HostingAccountRecord::registered(
            MockVta::WEBVH_SERVER_ID,
            STUB_WEBVH_SERVER_DID,
            "webvh-host.test",
            None,
        ),
    )
    .await
    .unwrap();

    let refreshed = client
        .dispatch_trust_task(GET, serde_json::json!({ "refresh": true }), 10)
        .await
        .expect("get with refresh");
    assert_eq!(refreshed["registered"], true);
    assert_eq!(refreshed["hosting"]["serverDid"], STUB_WEBVH_SERVER_DID);
    assert_eq!(refreshed["hosting"]["account"]["state"], "active");

    mock.shutdown().await;
}
