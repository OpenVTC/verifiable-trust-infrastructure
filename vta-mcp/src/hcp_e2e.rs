//! The bridge's HCP client end to end, against a real VTA (the `hcp`
//! feature) behind an embedded mediator — `MockVta`'s transport harness, as
//! `vta-service/tests/it/hcp_demo.rs` uses it.
//!
//! - **The agent client** is this crate's [`HcpClient`] under a `did:webvh`
//!   with no ACL entry, its document advertising TSP and DIDComm at the
//!   mediator. Run twice: once where the VTA's document advertises TSP and
//!   DIDComm (the client picks **TSP** and rides it on its one DIDComm
//!   session's socket), once where only DIDComm is usable (it picks DIDComm).
//!   Either way the VTA pushes the revocation notice over TSP (the agent's
//!   document advertises it), and the client's listener reads both legs.
//! - **Keyring** is the admin `did:key` (the `[hcp] management_client`) over
//!   DIDComm: it approves the held request, writes an entry and revokes.
//!
//! What it shows: the hold, the approval and the resubmission; a query that
//! returns the entry; that no tool result carries the token; and that the
//! revocation notice the VTA pushes is received by the client's listener,
//! purges the grant and is acknowledged (`revocation.notified`, delivered).
//!
//! Run: `cargo test -p vta-mcp --features hcp-e2e -- hcp_e2e`.

use std::sync::Arc;
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::config::ATMConfig;
use serde_json::{Value, json};
use vta_hcp::events::{self, EventOutcome, HcpEventKind};
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::didcomm_session::DIDCommSession;
use vta_sdk::keys::KeyType;
use vta_sdk::session_hub::SessionHub;
use vta_sdk::trust_tasks as uris;
use vta_test_support::MockVta;

use vta_hcp_client::{EndReason, GrantStatus, GrantStore, HcpError, Operation};
use vta_sdk::session::{RecordStore, SealKey};

use crate::hcp::{ClientSecrets, HcpClient, HcpConfig, QueryArgs};

const AGENT_SEED: u8 = 0xC1;
const KEYRING_SEED: u8 = 0x4C;
const PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
const ENVELOPE: &str = "https://trusttasks.org/binding/didcomm/0.1/envelope";
const CONSENT_REQUEST: &str = "https://trusttasks.org/spec/task-consent/request/0.1";

fn public_multibase(seed: u8) -> String {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    vta_sdk::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
}

/// A private key as a multicodec-prefixed multibase.
fn private_multibase(codec: [u8; 2], key: [u8; 32]) -> String {
    let mut bytes = codec.to_vec();
    bytes.extend_from_slice(&key);
    multibase::encode(multibase::Base::Base58Btc, &bytes)
}

fn did_key(seed: u8) -> (String, String) {
    (
        format!("did:key:{}", public_multibase(seed)),
        private_multibase([0x80, 0x26], [seed; 32]),
    )
}

fn webvh(seed: u8) -> String {
    format!("did:webvh:QmZwdGm4Ux8bPEZ9kXqvTvKDZbyxGhAp3cVFgrmaxBe{seed:03}:agent.example")
}

fn x25519_secret(seed: u8) -> [u8; 32] {
    [seed ^ 0x5A; 32]
}

/// The agent's document: an Ed25519 key for its proofs, an X25519 key for
/// what is sealed to it, and TSP and DIDComm at the mediator.
fn webvh_document(seed: u8, mediator_did: &str) -> Value {
    let did = webvh(seed);
    let x = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(x25519_secret(seed)));
    let mut ka = vec![0xec, 0x01];
    ka.extend_from_slice(x.as_bytes());
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [
            { "id": format!("{did}#key-0"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": public_multibase(seed) },
            { "id": format!("{did}#key-1"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, &ka) },
        ],
        "authentication": [format!("{did}#key-0")],
        "assertionMethod": [format!("{did}#key-0")],
        "keyAgreement": [format!("{did}#key-1")],
        "service": [
            { "id": format!("{did}#tsp"), "type": "TSPTransport", "serviceEndpoint": mediator_did },
            { "id": format!("{did}#didcomm"), "type": "DIDCommMessaging",
              "serviceEndpoint": [{ "uri": mediator_did, "accept": ["didcomm/v2"] }] },
        ],
    })
}

/// The agent's keys as the `--hcp-client-secrets` bundle an operator gives.
fn webvh_bundle(seed: u8) -> DidSecretsBundle {
    let did = webvh(seed);
    DidSecretsBundle {
        did: did.clone(),
        secrets: vec![
            SecretEntry {
                key_id: format!("{did}#key-0"),
                key_type: KeyType::Ed25519,
                private_key_multibase: private_multibase([0x80, 0x26], [seed; 32]),
            },
            SecretEntry {
                key_id: format!("{did}#key-1"),
                key_type: KeyType::X25519,
                private_key_multibase: private_multibase([0x82, 0x26], x25519_secret(seed)),
            },
        ],
    }
}

/// A document from Keyring, signed for `purpose`, over DIDComm; the reply.
async fn keyring_task(
    session: &DIDCommSession,
    keyring: &str,
    vta_did: &str,
    purpose: &str,
    type_uri: &str,
    payload: Value,
) -> Value {
    let mut doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": keyring,
        "recipient": vta_did,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    }))
    .unwrap();
    vta_test_support::sign_as_for(KEYRING_SEED, purpose, &mut doc);
    session
        .send_and_wait_trust_task(ENVELOPE, serde_json::to_value(&doc).unwrap(), 30)
        .await
        .expect("the VTA answers Keyring")
}

/// Ask for `access`, have Keyring approve the consent request the VTA pushes
/// it, and resubmit: the granted handle and its grant id.
async fn approved_grant(
    hcp: &HcpClient,
    session: &DIDCommSession,
    keyring: &str,
    vta_did: &str,
    actions: Value,
) -> (String, String, String) {
    let held = hcp
        .request_access(json!({
            "access": [{
                "type": "https://hcp.example/spec/authorization/context-access",
                "actions": actions,
                "categories": ["preferences"],
                "purposes": [{ "code": PURPOSE, "description": "Book travel the way you like it" }],
            }],
        }))
        .await
        .expect("held");
    let handle = held["handle"].as_str().unwrap().to_owned();
    let consent = loop {
        let raw = session
            .receive_next(30)
            .await
            .expect("Keyring's inbox")
            .expect("a consent request reaches Keyring");
        let msg: Value = serde_json::from_str(&raw).unwrap();
        if msg["body"]["type"] == CONSENT_REQUEST {
            break msg["body"].clone();
        }
    };
    let decided = keyring_task(
        session,
        keyring,
        vta_did,
        "assertionMethod",
        uris::TASK_TASK_CONSENT_DECISION_0_2,
        json!({
            "challenge": consent["payload"]["challenge"],
            "payloadDigest": consent["payload"]["payloadDigest"],
            "decision": "approve",
        }),
    )
    .await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");
    hcp.ready_now(&handle).await;
    let granted = hcp.access_status(&handle).await.expect("granted");
    assert_eq!(granted["status"], "granted", "{granted}");
    (
        handle,
        granted["grant"]["grantId"].as_str().unwrap().to_owned(),
        granted["grant"]["subject"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("a subject: {granted}"))
            .to_owned(),
    )
}

/// A create request for `value`, about the grant's `subject`.
fn create_request(value: &str, subject: &str) -> Value {
    json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": subject },
        "content": { "profile": vta_hcp::stub::fixtures::TEXT_PROFILE, "value": value },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "agent-observed" } },
        "purpose": PURPOSE,
    })
}

/// How many entries `hcp` can read whose content is exactly `value`.
async fn matching(hcp: &HcpClient, handle: &str, value: &str) -> usize {
    let answer = hcp
        .query(handle, QueryArgs::new("seat", PURPOSE))
        .await
        .expect("the query is answered");
    answer["entries"].as_array().map_or(0, |entries| {
        entries
            .iter()
            .filter(|e| e["content"]["value"] == value)
            .count()
    })
}

fn code(reply: &Value) -> Option<&str> {
    reply.pointer("/payload/code").and_then(Value::as_str)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hcp_client_over_tsp_end_to_end() {
    run(true).await;
}

/// The same, against a VTA document whose only usable transport for the
/// client is DIDComm (the harness's own: its `#tsp` names a URL, which no
/// client routes TSP through) — DIDComm, not a refusal and not REST.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hcp_client_over_didcomm_end_to_end() {
    run(false).await;
}

async fn run(over_tsp: bool) {
    let mock = MockVta::start_with_transports_configured(|b| b, |_| {}).await;
    mock.configure_messaging().await;
    let vta_did = mock.vta_did().to_owned();
    let mediator = mock.mediator_did().to_owned();

    // Keyring: the admin DID and the VTA's management client.
    let (keyring, keyring_key) = did_key(KEYRING_SEED);
    mock.register_mediator_account(&keyring).await;
    mock.grant_super_admin(&keyring).await;
    mock.ctx.state.config.write().await.hcp.management_client = Some(keyring.clone());
    // The person's HCP context (hcp-memory-one-store.md §4.1), as Keyring
    // sets it with `hcp/context-sources/set`: an entry is created into it.
    mock.ctx
        .state
        .hcp
        .stores
        .put_context_sources(&vta_hcp::context_sources::ContextSourcesRecord {
            sources: vec![vta_hcp::context_sources::ContextSource {
                context_id: "general".into(),
                prefixes: Vec::new(),
                excluded_prefixes: None,
                default_category: "general_preferences".into(),
            }],
            set_by: keyring.clone(),
            set_at: affinidi_time::now(),
            request: None,
        })
        .await
        .expect("the person's HCP context is set");

    // The agent: a did:webvh with no ACL entry, its document where each party
    // resolves it (no host serves a test did:webvh).
    let agent = webvh(AGENT_SEED);
    let document = webvh_document(AGENT_SEED, &mediator);
    mock.seed_did_document(&agent, document.clone()).await;
    mock.register_mediator_account(&agent).await;
    let mut resolver = DIDCacheClient::new(vta_sdk::resolver::build_did_cache_config(None))
        .await
        .expect("a DID resolver");
    resolver
        .add_did_document(&agent, serde_json::from_value(document).unwrap())
        .await;
    let hub = SessionHub::with_configs(
        TDKConfig::builder()
            .with_did_resolver(resolver.clone())
            .build()
            .expect("a TDK config"),
        ATMConfig::builder().build().expect("an ATM config"),
    )
    .await
    .expect("the agent's session hub");

    // The harness's VTA is a `did:peer:2` whose `#tsp` names the mediator's
    // URL, not its DID — a size workaround `MockVta` documents and confines to
    // tests. The client (like the SDK's own discovery) routes TSP only through
    // a mediator DID, so for the TSP run the document it reads the VTA's
    // transports from is the VTA's own with `#tsp` restored to the workspace
    // convention: the mediator's DID. Nothing else changes; the VTA's keys are
    // its own. The DIDComm run reads the harness's document as it is.
    let mut vta_document = serde_json::to_value(
        resolver
            .resolve(&vta_did)
            .await
            .expect("the VTA's did:peer resolves")
            .doc,
    )
    .unwrap();
    for service in vta_document["service"]
        .as_array_mut()
        .expect("services")
        .iter_mut()
        .filter(|_| over_tsp)
    {
        let is_tsp = match &service["type"] {
            Value::String(t) => t == "TSPTransport",
            Value::Array(ts) => ts.iter().any(|t| t == "TSPTransport"),
            _ => false,
        };
        if is_tsp {
            service["serviceEndpoint"] = json!(mediator);
        }
    }
    let mut vta_resolver = DIDCacheClient::new(vta_sdk::resolver::build_did_cache_config(None))
        .await
        .expect("a DID resolver");
    vta_resolver
        .add_did_document(&vta_did, serde_json::from_value(vta_document).unwrap())
        .await;

    let hcp = HcpClient::new(
        HcpConfig::new(
            ClientSecrets::Bundle(webvh_bundle(AGENT_SEED)),
            vta_did.clone(),
        )
        .with_mediator_did(Some(mediator.clone()))
        .with_hub(hub.clone())
        .with_resolver(vta_resolver.clone()),
    )
    .expect("the HCP client");

    let session = DIDCommSession::connect(&keyring, &keyring_key, &vta_did, &mediator)
        .await
        .expect("Keyring connects");

    // 1. The request is held while the person decides.
    let request = json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": ["preferences"],
            "purposes": [{ "code": PURPOSE, "description": "Book travel the way you like it" }],
        }],
    });
    let held = hcp.request_access(request).await.expect("held");
    assert_eq!(held["status"], "pending", "{held}");
    let handle = held["handle"].as_str().unwrap().to_owned();
    assert_eq!(
        hcp.list().await["transport"],
        if over_tsp { "tsp" } else { "didcomm" },
        "TSP > DIDComm, from what the VTA's document advertises"
    );

    // 2. Keyring approves the consent request the VTA pushed it.
    let consent = loop {
        let raw = session
            .receive_next(30)
            .await
            .expect("Keyring's inbox")
            .expect("a consent request reaches Keyring");
        let msg: Value = serde_json::from_str(&raw).unwrap();
        if msg["body"]["type"] == CONSENT_REQUEST {
            break msg["body"].clone();
        }
    };
    assert_eq!(consent["payload"]["requester"], agent);
    let decided = keyring_task(
        &session,
        &keyring,
        &vta_did,
        "assertionMethod",
        uris::TASK_TASK_CONSENT_DECISION_0_2,
        json!({
            "challenge": consent["payload"]["challenge"],
            "payloadDigest": consent["payload"]["payloadDigest"],
            "decision": "approve",
        }),
    )
    .await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");

    // 3. The resubmission: granted, with no token in sight.
    hcp.ready_now(&handle).await;
    let granted = hcp.access_status(&handle).await.expect("granted");
    assert_eq!(granted["status"], "granted", "{granted}");
    let grant_id = granted["grant"]["grantId"].as_str().unwrap().to_owned();

    // 4. Keyring writes an entry; the agent queries it over TSP.
    let created = keyring_task(
        &session,
        &keyring,
        &vta_did,
        "authentication",
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        json!({
            "schema": "https://hcp.example/spec/entry/2.0",
            "subject": { "id": "urn:uuid:5f0e4c1a-8b2d-4e6f-9a3c-7d1b2e4f6a80" },
            "content": {
                "profile": vta_hcp::stub::fixtures::TEXT_PROFILE,
                "value": "Prefers a window seat",
            },
            "assertion": { "declarationType": "person-declared" },
            "classification": { "categories": ["preferences"] },
            "record": { "provenance": { "source": "person-input" } },
        }),
    )
    .await;
    assert!(code(&created).is_none(), "created: {created}");
    let answer = hcp
        .query(&handle, QueryArgs::new("seat", PURPOSE))
        .await
        .expect("the query is answered");
    assert_eq!(
        answer["entries"][0]["content"]["value"], "Prefers a window seat",
        "{answer}"
    );

    // HCP 10.5: nothing the model was handed carries the token.
    for shown in [&held, &granted, &answer, &hcp.list().await] {
        assert!(!shown.to_string().contains("accessToken"), "{shown}");
    }

    // 4b. Step 6, `hcp/entries/create` under a grant. The first grant holds
    //     `read` only: a write under it is refused. A second grant holds
    //     `write`: its entry is read back, a repeated idempotency key
    //     creates nothing twice, and a new key does (the control, so the
    //     dedup is shown to be what held the count at one).
    let read_subject = granted["grant"]["subject"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("a subject: {granted}"))
        .to_owned();
    let refused = hcp
        .library()
        .create_entry(
            &handle,
            create_request("Aisle seat on long flights", &read_subject),
            "no-write-1",
        )
        .await
        .expect_err("a read-only grant cannot write");
    assert!(
        matches!(&refused, HcpError::Refused { operation: Operation::CreateEntry, code, .. } if code == "permissionDenied"),
        "{refused}"
    );
    assert!(!refused.to_string().contains("accessToken"));
    assert_eq!(
        matching(&hcp, &handle, "Aisle seat on long flights").await,
        0,
        "nothing was written"
    );

    let (writer, _writer_grant, subject) =
        approved_grant(&hcp, &session, &keyring, &vta_did, json!(["read", "write"])).await;
    let first = hcp
        .library()
        .create_entry(
            &writer,
            create_request("Aisle seat on long flights", &subject),
            "seat-1",
        )
        .await
        .expect("a write grant creates");
    assert!(
        !first.payload.to_string().contains("accessToken"),
        "{}",
        first.payload
    );
    assert_eq!(
        matching(&hcp, &writer, "Aisle seat on long flights").await,
        1,
        "read back"
    );
    let again = hcp
        .library()
        .create_entry(
            &writer,
            create_request("Aisle seat on long flights", &subject),
            "seat-1",
        )
        .await
        .expect("a repeated key is answered");
    assert_eq!(again.payload, first.payload, "the first answer, replayed");
    assert_eq!(
        matching(&hcp, &writer, "Aisle seat on long flights").await,
        1,
        "nothing twice"
    );
    hcp.library()
        .create_entry(
            &writer,
            create_request("Aisle seat on long flights", &subject),
            "seat-2",
        )
        .await
        .expect("a new key creates");
    assert_eq!(
        matching(&hcp, &writer, "Aisle seat on long flights").await,
        2,
        "the control"
    );

    // 5. The person revokes; the client's listener receives the notice,
    //    purges the grant and acknowledges it.
    let revoked = keyring_task(
        &session,
        &keyring,
        &vta_did,
        "authentication",
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
    )
    .await;
    assert!(code(&revoked).is_none(), "revoked: {revoked}");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let state = hcp.access_status(&handle).await.unwrap();
        if state["status"] == "ended" {
            assert_eq!(state["grantId"], grant_id);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the notice never reached the client: {state}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let rows = events::index_rows(&mock.ctx.state.hcp.stores)
            .await
            .unwrap();
        if rows.iter().any(|r| {
            r.event.kind == HcpEventKind::RevocationNotified
                && r.event.outcome == EventOutcome::Delivered
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the acknowledgement never reached the VTA"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    hcp.shutdown().await;

    // 6. Step 14: keeping a connection.
    let stack = Stack {
        keyring: &keyring,
        vta_did: &vta_did,
        mediator: &mediator,
        hub: &hub,
        resolver: &vta_resolver,
    };
    kept_connection(&stack, &session).await;

    session.shutdown().await;
    hub.shutdown().await;
    mock.shutdown().await;
}

/// What the keeping test needs of the stack `run` built.
struct Stack<'a> {
    keyring: &'a str,
    vta_did: &'a str,
    mediator: &'a str,
    hub: &'a Arc<SessionHub>,
    resolver: &'a DIDCacheClient,
}

fn kept_request() -> Value {
    json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": ["preferences"],
            "purposes": [{ "code": PURPOSE, "description": "Book travel the way you like it" }],
        }],
    })
}

/// A library client for the agent identity, keeping its grants in `store`.
fn kept_client(stack: &Stack<'_>, store: &GrantStore) -> Arc<vta_hcp_client::HcpClient> {
    vta_hcp_client::HcpClient::new(
        HcpConfig::new(
            ClientSecrets::Bundle(webvh_bundle(AGENT_SEED)),
            stack.vta_did.to_owned(),
        )
        .with_mediator_did(Some(stack.mediator.to_owned()))
        .with_hub(stack.hub.clone())
        .with_resolver(stack.resolver.clone())
        .with_grant_store(store.clone()),
    )
    .expect("a client that keeps its grants")
}

/// Ask `asking` (persistent or not), have Keyring approve the consent request
/// and elect `elected`, and collect the grant: its handle and what the client
/// reports of it.
async fn ask_approve_elect(
    stack: &Stack<'_>,
    client: &Arc<vta_hcp_client::HcpClient>,
    session: &DIDCommSession,
    elected: &str,
) -> vta_hcp_client::GrantInfo {
    let held = client
        .request_access_persistent(kept_request())
        .await
        .expect("held");
    let GrantStatus::Pending {
        handle, thread_id, ..
    } = held
    else {
        panic!("held: {held:?}")
    };
    let consent = loop {
        let raw = session
            .receive_next(30)
            .await
            .expect("Keyring's inbox")
            .expect("a consent request reaches Keyring");
        let msg: Value = serde_json::from_str(&raw).unwrap();
        if msg["body"]["type"] == CONSENT_REQUEST {
            break msg["body"].clone();
        }
    };
    // The VTA says a persistence choice is pending (`electBy`), rule 2.
    assert!(
        consent.to_string().contains("electBy"),
        "the person is offered the choice: {consent}"
    );
    let decided = keyring_task(
        session,
        stack.keyring,
        stack.vta_did,
        "assertionMethod",
        uris::TASK_TASK_CONSENT_DECISION_0_2,
        json!({
            "challenge": consent["payload"]["challenge"],
            "payloadDigest": consent["payload"]["payloadDigest"],
            "decision": "approve",
        }),
    )
    .await;
    assert!(code(&decided).is_none(), "approved: {decided}");

    // Approved, not yet elected: nothing is issued.
    client.ready_now(&handle).await;
    let waiting = client.access_status(&handle).await.expect("waiting");
    assert!(
        matches!(waiting, GrantStatus::Pending { .. }),
        "no grant before the election: {waiting:?}"
    );
    let elect = keyring_task(
        session,
        stack.keyring,
        stack.vta_did,
        "authentication",
        uris::TASK_HCP_GRANTS_ELECT_0_1,
        json!({ "requestThreadId": thread_id, "grantType": elected }),
    )
    .await;
    assert!(code(&elect).is_none(), "elected: {elect}");
    client.ready_now(&handle).await;
    match client.access_status(&handle).await.expect("granted") {
        GrantStatus::Granted(info) => info,
        other => panic!("granted: {other:?}"),
    }
}

/// How many entries `client` can read under `handle`.
async fn readable(client: &Arc<vta_hcp_client::HcpClient>, handle: &str) -> usize {
    let answer = client
        .query(handle, vta_hcp_client::QueryArgs::new("seat", PURPOSE))
        .await
        .expect("the query is answered");
    answer.payload["entries"].as_array().map_or(0, Vec::len)
}

/// Step 14 against the real VTA: a library that asks for persistence, is
/// elected by the person, keeps no token, survives a restart by renewing with
/// its key, and is ended by revocation (made while it was down); a request
/// the person elects as temporary stays temporary.
///
/// Not covered here: 24 hours and the renewal horizon passing, which the VTA's
/// own clock-injected tests (`vta-hcp` C9) and this crate's fake-VTA tests
/// cover, since this harness runs on the real clock.
async fn kept_connection(stack: &Stack<'_>, session: &DIDCommSession) {
    let dir = std::env::temp_dir().join(format!("hcp-e2e-kept-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = || {
        GrantStore::new(
            Arc::new(RecordStore::file(dir.clone()).with_seal_key(SealKey::from_bytes([7; 32]))),
            stack.vta_did.to_owned(),
        )
    };

    // Elected persistent: a persistent grant, kept with no token.
    let first = kept_client(stack, &store());
    let kept = ask_approve_elect(stack, &first, session, "persistent").await;
    assert!(kept.persistent, "{kept:?}");
    let grant_id = kept.grant["grantId"].as_str().unwrap().to_owned();
    assert_eq!(kept.grant["grantType"], "persistent");
    let before = readable(&first, &kept.handle).await;
    let records = store().load_all();
    let record = records[0].1.as_ref().expect("a readable record");
    assert!(record.persistent && record.token.is_none(), "{record:?}");

    // Elected temporary after asking for persistence: stays temporary.
    let other = ask_approve_elect(stack, &first, session, "temporary").await;
    assert!(!other.persistent, "{other:?}");
    assert_eq!(other.grant["grantType"], "temporary");
    first.shutdown().await;
    drop(first);

    // A restart: a new client over the same store, no token anywhere, the
    // client's key renews the persistent grant.
    let mut at_rest = String::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        at_rest.push_str(&String::from_utf8_lossy(
            &std::fs::read(e.unwrap().path()).unwrap(),
        ));
    }

    assert!(!at_rest.contains("hcp_at_"), "no token at rest");
    let second = kept_client(stack, &store());
    let restored = second.restore_grants().await.expect("restored");
    let back = restored
        .iter()
        .find_map(|s| match s {
            GrantStatus::Granted(i) if i.grant["grantId"] == grant_id.as_str() => Some(i.clone()),
            _ => None,
        })
        .expect("the persistent grant came back");
    assert!(back.persistent);
    assert_eq!(readable(&second, &back.handle).await, before);
    second.shutdown().await;
    drop(second);

    // Revoked while the client was down: it ends at the next start.
    let revoked = keyring_task(
        session,
        stack.keyring,
        stack.vta_did,
        "authentication",
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
    )
    .await;
    assert!(code(&revoked).is_none(), "revoked: {revoked}");
    let third = kept_client(stack, &store());
    let restored = third.restore_grants().await.expect("restored");
    let ended = restored
        .iter()
        .find(|s| s.handle() == back.handle)
        .unwrap_or_else(|| panic!("the handle is reported: {restored:?}"));
    assert!(
        matches!(
            ended,
            GrantStatus::Ended {
                reason: EndReason::RenewalRefused { .. } | EndReason::TokenRefused { .. },
                ..
            }
        ),
        "{ended:?}"
    );
    third.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
