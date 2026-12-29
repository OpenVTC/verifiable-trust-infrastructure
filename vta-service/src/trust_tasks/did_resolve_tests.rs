//! `vta/dids/resolve/0.1` and `0.2`: what is resolved, what is refused and
//! by which code, and that a refusal for policy, size or reachability is one
//! indistinguishable `resolutionFailed`.
//!
//! The `did:webvh` fixtures are served on loopback by wiremock, which the
//! production policy refuses — so the happy paths run under [`dev_egress`]
//! (the operator's development switch, rule 12), and the same fixtures are
//! then asked for under [`public_egress`] to show the refusal.

use std::sync::Arc;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
use trust_tasks_rs::TypeUri;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

const DID_KEY: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const DID_JSONL: &str = "/.well-known/did.jsonl";

async fn egress(allow_private: bool) -> Egress {
    let policy = if allow_private {
        HostPolicy::AllowPrivate
    } else {
        HostPolicy::PublicOnly
    };
    let resolver = DIDCacheClient::new(
        DIDCacheConfigBuilder::default()
            .with_host_policy(policy)
            .with_max_did_size_in_bytes(vta_sdk::resolver::MAX_RESOLVABLE_DID_BYTES)
            .build(),
    )
    .await
    .expect("resolver");
    Egress {
        allow_private,
        resolver,
    }
}

/// The development policy: loopback allowed. Test fixtures only.
async fn dev_egress() -> Egress {
    egress(true).await
}

/// The production default.
async fn public_egress() -> Egress {
    egress(false).await
}

fn ts(s: &str) -> std::time::SystemTime {
    affinidi_time::parse_rfc3339(s).unwrap()
}

/// A signed two-entry `did:webvh` log for `localhost:{port}`: version 1 made
/// at 2026-01-01, version 2 (one more service) at 2026-06-01.
async fn mint_log(port: u16) -> (String, String, String) {
    use didwebvh_rs::prelude::*;
    let (_, key) = didwebvh_rs::did_key::generate_did_key(KeyType::Ed25519).unwrap();
    let pk = key.get_public_keymultibase().unwrap();
    let doc_for = |did: &str, services: usize| {
        let service: Vec<Value> = (0..services)
            .map(|i| json!({ "id": format!("{did}#svc-{i}"), "type": "LinkedDomains", "serviceEndpoint": "https://example.com/" }))
            .collect();
        json!({
            "id": did,
            "@context": ["https://www.w3.org/ns/did/v1"],
            "verificationMethod": [{
                "id": format!("{did}#key-0"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": pk,
            }],
            "authentication": [format!("{did}#key-0")],
            "assertionMethod": [format!("{did}#key-0")],
            "service": service,
        })
    };
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(pk.clone())])),
        ..Default::default()
    };
    let template = format!("did:webvh:{{SCID}}:localhost%3A{port}");
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(
            Some(ts("2026-01-01T00:00:00Z")),
            &doc_for(&template, 0),
            &params,
            &key,
        )
        .await
        .unwrap();
    let did = format!("did:webvh:{}:localhost%3A{port}", state.scid());
    state
        .create_log_entry(
            Some(ts("2026-06-01T00:00:00Z")),
            &doc_for(&did, 1),
            &params,
            &key,
        )
        .await
        .unwrap();
    let v1 = state.log_entries()[0].get_version_id().to_string();
    let log: String = state
        .log_entries()
        .iter()
        .map(|e| format!("{}\n", serde_json::to_string(&e.log_entry).unwrap()))
        .collect();
    (did, log, v1)
}

/// A server publishing a freshly minted two-version DID.
async fn serve() -> (MockServer, String, String) {
    let server = MockServer::start().await;
    let (did, log, v1) = mint_log(server.address().port()).await;
    Mock::given(method("GET"))
        .and(path(DID_JSONL))
        .respond_with(ResponseTemplate::new(200).set_body_string(log))
        .mount(&server)
        .await;
    (server, did, v1)
}

async fn requests(server: &MockServer) -> usize {
    server.received_requests().await.unwrap_or_default().len()
}

fn task(payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1
        .parse()
        .expect("uri");
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice::<Value>(&out.body).expect("JSON")["payload"].clone()
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)["code"]
        .as_str()
        .unwrap_or("<success>")
        .to_string()
}

fn version_of(r: &Resolved) -> &str {
    r.document_metadata["versionId"].as_str().unwrap()
}

// ── did:key, did:peer: nothing fetched ──────────────────────────────────────

#[tokio::test]
async fn a_did_key_resolves_to_its_document() {
    let r = resolve(&public_egress().await, DID_KEY, &Selector::Current)
        .await
        .expect("resolves");
    assert_eq!(r.document["id"], DID_KEY);
    assert_eq!(r.resolution_metadata["contentType"], CONTENT_TYPE);
    assert!(!r.resolution_metadata.contains_key("error"), "rule 6");
}

#[tokio::test]
async fn a_did_key_that_is_not_a_key_is_invalid() {
    let e = resolve(
        &public_egress().await,
        "did:key:z6MkNotAKey",
        &Selector::Current,
    )
    .await
    .unwrap_err();
    assert_eq!(e, Failure::InvalidDid);
}

#[tokio::test]
async fn a_method_not_served_or_a_version_of_a_method_without_versions_is_unsupported() {
    let eg = public_egress().await;
    for did in [
        "did:ethr:0x1:0xb9c5714089478a327f09197987f16f9e5d936e8a",
        "did:cheqd:mainnet:abc",
    ] {
        assert_eq!(
            resolve(&eg, did, &Selector::Current).await.unwrap_err(),
            Failure::UnsupportedMethod,
            "{did}"
        );
    }
    let at = Selector::Time(crate::clock::now());
    assert_eq!(
        resolve(&eg, DID_KEY, &at).await.unwrap_err(),
        Failure::UnsupportedMethod
    );
    assert_eq!(
        resolve(&eg, "did:web:example.com", &Selector::Id("1".into()))
            .await
            .unwrap_err(),
        Failure::UnsupportedMethod
    );
}

#[tokio::test]
async fn an_oversize_or_url_shaped_did_is_refused_before_any_resolution() {
    let eg = public_egress().await;
    let long = format!("did:key:z{}", "a".repeat(MAX_DID_LEN));
    for did in [
        long.as_str(),
        "did:web:example.com/path",
        "did:key",
        "not-a-did",
    ] {
        assert_eq!(
            resolve(&eg, did, &Selector::Current).await.unwrap_err(),
            Failure::InvalidDid,
            "{did}"
        );
    }
}

// ── did:webvh under the development policy ─────────────────────────────────

#[tokio::test]
async fn a_did_webvh_resolves_with_its_metadata() {
    let (server, did, _) = serve().await;
    let r = resolve(&dev_egress().await, &did, &Selector::Current)
        .await
        .expect("resolves");
    assert_eq!(r.document["id"], did.as_str());
    assert!(version_of(&r).starts_with("2-"), "the current version");
    assert_eq!(r.document_metadata["created"], "2026-01-01T00:00:00Z");
    assert_eq!(r.document_metadata["updated"], "2026-06-01T00:00:00Z");
    assert_eq!(r.document_metadata["deactivated"], false);
    assert!(requests(&server).await > 0);
}

#[tokio::test]
async fn version_time_selects_the_version_in_force_at_that_instant() {
    let (_server, did, v1) = serve().await;
    let eg = dev_egress().await;
    let at = |s: &str| Selector::Time(crate::clock::parse(s).unwrap());

    let r = resolve(&eg, &did, &at("2026-03-01T00:00:00Z"))
        .await
        .expect("v1");
    assert_eq!(version_of(&r), v1);
    assert_eq!(r.document_metadata["updated"], "2026-01-01T00:00:00Z");

    let r = resolve(&eg, &did, &at("2026-07-01T00:00:00Z"))
        .await
        .expect("v2");
    assert!(version_of(&r).starts_with("2-"));

    // Before the DID existed: the verified log answers authoritatively.
    assert_eq!(
        resolve(&eg, &did, &at("2025-01-01T00:00:00Z"))
            .await
            .unwrap_err(),
        Failure::NotFound
    );
}

#[tokio::test]
async fn version_id_selects_that_entry_and_an_unknown_one_is_not_found() {
    let (_server, did, v1) = serve().await;
    let eg = dev_egress().await;
    let r = resolve(&eg, &did, &Selector::Id(v1.clone()))
        .await
        .expect("v1");
    assert_eq!(version_of(&r), v1);
    // Version 1 predates the `#svc-0` service version 2 added.
    let services = r.document["service"].to_string();
    assert!(!services.contains("#svc-0"), "{services}");

    for id in ["9-QmNoSuchEntry", "1-x&versionNumber=2", "nope"] {
        assert_eq!(
            resolve(&eg, &did, &Selector::Id(id.into()))
                .await
                .unwrap_err(),
            Failure::NotFound,
            "{id}"
        );
    }
}

#[tokio::test]
async fn a_did_webvh_the_host_does_not_serve_is_not_found() {
    let server = MockServer::start().await;
    let (did, _, _) = mint_log(server.address().port()).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    assert_eq!(
        resolve(&dev_egress().await, &did, &Selector::Current)
            .await
            .unwrap_err(),
        Failure::NotFound
    );
}

#[tokio::test]
async fn a_body_over_the_fetch_bound_fails_resolution() {
    let server = MockServer::start().await;
    let (did, _, _) = mint_log(server.address().port()).await;
    let huge = "x".repeat(MAX_FETCH_BYTES as usize + 1);
    Mock::given(method("GET"))
        .and(path(DID_JSONL))
        .respond_with(ResponseTemplate::new(200).set_body_string(huge))
        .mount(&server)
        .await;
    assert_eq!(
        resolve(&dev_egress().await, &did, &Selector::Current)
            .await
            .unwrap_err(),
        Failure::ResolutionFailed
    );
}

#[tokio::test]
async fn a_log_that_does_not_verify_fails_resolution() {
    let server = MockServer::start().await;
    let (did, log, _) = mint_log(server.address().port()).await;
    let tampered = log.replace("example.com", "evil.example");
    Mock::given(method("GET"))
        .and(path(DID_JSONL))
        .respond_with(ResponseTemplate::new(200).set_body_string(tampered))
        .mount(&server)
        .await;
    assert_eq!(
        resolve(&dev_egress().await, &did, &Selector::Current)
            .await
            .unwrap_err(),
        Failure::ResolutionFailed
    );
}

// ── The egress policy (rules 7 – 13) ───────────────────────────────────────

/// The same served fixture, asked for under the production policy: refused
/// before any request reaches the host, as the one `resolutionFailed`.
#[tokio::test]
async fn a_private_host_is_never_contacted_and_reads_as_resolution_failed() {
    let (server, did, _) = serve().await;
    let eg = public_egress().await;
    assert_eq!(
        resolve(&eg, &did, &Selector::Current).await.unwrap_err(),
        Failure::ResolutionFailed
    );
    let port = server.address().port();
    for private in [
        "did:webvh:QmPKdBwr4FGMmY5gEy3U8VLK2SUGVMF8Kbc1VZzvwKsHFc:metadata.google.internal".into(),
        format!("did:web:localhost%3A{port}"),
        "did:web:10.0.0.1".into(),
        "did:web:metadata.google.internal".into(),
    ] {
        assert_eq!(
            resolve(&eg, &private, &Selector::Current)
                .await
                .unwrap_err(),
            Failure::ResolutionFailed,
            "{private}"
        );
    }
    // An IP-literal host is not a did:webvh domain name: refused from the
    // string alone (`invalidDid`), before any request and whatever the
    // policy, so the answer tells the caller nothing about the network.
    for literal in [
        format!("did:webvh:QmPKdBwr4FGMmY5gEy3U8VLK2SUGVMF8Kbc1VZzvwKsHFc:127.0.0.1%3A{port}"),
        "did:webvh:QmPKdBwr4FGMmY5gEy3U8VLK2SUGVMF8Kbc1VZzvwKsHFc:169.254.169.254".into(),
    ] {
        assert_eq!(
            resolve(&eg, &literal, &Selector::Current)
                .await
                .unwrap_err(),
            Failure::InvalidDid,
            "{literal}"
        );
        assert_eq!(
            resolve(&dev_egress().await, &literal, &Selector::Current)
                .await
                .unwrap_err(),
            Failure::InvalidDid,
            "{literal}: the same under either policy"
        );
    }
    assert_eq!(requests(&server).await, 0, "no fetch reached the host");
}

/// Rule 13: the wire says nothing about why — the same code, the same fixed
/// message, no details — for a refused address and an unreachable host alike.
#[tokio::test]
async fn refused_and_unreachable_answer_identically() {
    let doc = task(json!({ "did": DID_KEY }));
    let refused = answer(&doc, Err(Failure::ResolutionFailed));
    let b = body(&refused);
    assert_eq!(b["code"], "vta/dids/resolve:resolutionFailed");
    assert_eq!(b["message"], RESOLUTION_FAILED_MESSAGE);
    assert_eq!(b["retryable"], true);
    assert!(b.get("details").is_none(), "{b}");

    // A host that answers nothing (a closed loopback port, dev policy) and a
    // private one (production policy) produce the same failure value, so the
    // same answer.
    // A port nothing listens on (wiremock pools its servers, so a dropped
    // `MockServer` may still answer).
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let did =
        format!("did:webvh:QmPKdBwr4FGMmY5gEy3U8VLK2SUGVMF8Kbc1VZzvwKsHFc:localhost%3A{closed}");
    let unreachable = resolve(&dev_egress().await, &did, &Selector::Current).await;
    let blocked = resolve(&public_egress().await, &did, &Selector::Current).await;
    assert_eq!(unreachable.unwrap_err(), Failure::ResolutionFailed);
    assert_eq!(blocked.unwrap_err(), Failure::ResolutionFailed);
}

#[test]
fn an_oversized_document_is_refused_rather_than_answered() {
    let doc = task(json!({ "did": DID_KEY }));
    let mut document = Map::new();
    for i in 0..=MAX_DOCUMENT_PROPERTIES {
        document.insert(format!("m{i}"), json!(i));
    }
    let wide = Resolved {
        document,
        document_metadata: Map::new(),
        resolution_metadata: resolution_metadata(),
    };
    assert_eq!(
        code(&answer(&doc, Ok(wide))),
        "vta/dids/resolve:resolutionFailed"
    );

    let mut document = Map::new();
    document.insert("id".into(), json!(DID_KEY));
    document.insert("big".into(), json!("x".repeat(MAX_RESPONSE_PAYLOAD_BYTES)));
    let heavy = Resolved {
        document,
        document_metadata: Map::new(),
        resolution_metadata: resolution_metadata(),
    };
    assert_eq!(
        code(&answer(&doc, Ok(heavy))),
        "vta/dids/resolve:resolutionFailed"
    );
}

// ── The handler: selectors, rate ───────────────────────────────────────────

#[tokio::test]
async fn both_version_selectors_is_invalid_did() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let out = handle_resolve(
        &state,
        &crate::test_support::super_admin_claims(),
        task(json!({
            "did": DID_KEY,
            "versionTime": "2026-01-01T00:00:00Z",
            "versionId": "1-Qm",
        })),
    )
    .await;
    assert_eq!(code(&out), "vta/dids/resolve:invalidDid");
}

#[tokio::test]
async fn the_handler_answers_a_did_key_with_the_response_shape() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let out = handle_resolve(
        &state,
        &crate::test_support::super_admin_claims(),
        task(json!({ "did": DID_KEY })),
    )
    .await;
    let b = body(&out);
    assert_eq!(code(&out), "<success>", "{b}");
    assert_eq!(b["didDocument"]["id"], DID_KEY);
    assert!(b["didDocumentMetadata"].is_object());
    assert_eq!(b["didResolutionMetadata"]["contentType"], CONTENT_TYPE);
}

#[tokio::test]
async fn a_caller_over_its_rate_is_refused_with_retry_after() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let caller = crate::test_support::super_admin_claims();
    for _ in 0..RESOLVES_PER_WINDOW {
        let out = handle_resolve(&state, &caller, task(json!({ "did": DID_KEY }))).await;
        assert_eq!(code(&out), "<success>");
    }
    let out = handle_resolve(&state, &caller, task(json!({ "did": DID_KEY }))).await;
    let b = body(&out);
    assert_eq!(b["code"], "vta/dids/resolve:rateLimited", "{b}");
    assert_eq!(b["retryable"], true);
    let after: std::time::SystemTime =
        crate::clock::parse(b["retryAfter"].as_str().expect("retryAfter")).unwrap();
    assert!(after > crate::clock::now());

    // Another caller has its own window.
    let mut other = caller.clone();
    other.did = "did:key:z6MkOtherCaller".into();
    let out = handle_resolve(&state, &other, task(json!({ "did": DID_KEY }))).await;
    assert_eq!(code(&out), "<success>");
}

#[test]
fn a_rate_window_reopens_when_it_closes() {
    let l = ResolveRateLimiter::new();
    let t0 = Instant::now();
    assert!(l.try_acquire_at("did:a", 2, t0).is_ok());
    assert!(l.try_acquire_at("did:a", 2, t0).is_ok());
    let wait = l
        .try_acquire_at("did:a", 2, t0 + Duration::from_secs(15))
        .unwrap_err();
    assert_eq!(wait, Duration::from_secs(45));
    assert!(l.try_acquire_at("did:b", 2, t0).is_ok());
    assert!(l.try_acquire_at("did:a", 2, t0 + RATE_WINDOW).is_ok());
}

#[test]
fn webvh_version_ids_are_number_dash_hash() {
    assert!(is_webvh_version_id("1-QmAbc123"));
    assert!(is_webvh_version_id("12-zQ3s"));
    for bad in ["", "1-", "-Qm", "a-Qm", "1-Qm&x=y", "1-Qm?x", "1"] {
        assert!(!is_webvh_version_id(bad), "{bad}");
    }
}

/// Every refusal goes out under the specification's code, with the
/// retryability it declares.
#[test]
fn each_failure_is_answered_with_its_declared_code() {
    let doc = task(json!({ "did": DID_KEY }));
    let wire = |f| body(&answer(&doc, Err(f)));
    let b = wire(Failure::InvalidDid);
    assert_eq!(b["code"], "vta/dids/resolve:invalidDid");
    assert_eq!(b["retryable"], false);
    let b = wire(Failure::UnsupportedMethod);
    assert_eq!(b["code"], "vta/dids/resolve:unsupportedMethod");
    assert_eq!(b["retryable"], false);
    let b = wire(Failure::NotFound);
    assert_eq!(b["code"], "vta/dids/resolve:notFound");
    assert_eq!(b["retryable"], false);
    let b = wire(Failure::ResolutionFailed);
    assert_eq!(b["code"], "vta/dids/resolve:resolutionFailed");
    assert_eq!(b["retryable"], true);
}

#[tokio::test]
async fn the_handler_refuses_a_method_it_does_not_serve() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let out = handle_resolve(
        &state,
        &crate::test_support::super_admin_claims(),
        task(json!({ "did": "did:ethr:0x1:0xb9c5714089478a327f09197987f16f9e5d936e8a" })),
    )
    .await;
    assert_eq!(code(&out), "vta/dids/resolve:unsupportedMethod");
}

// ── 0.2: post-quantum `did:key`s (trust-tasks-tf #1552) ─────────────────────

fn task_at(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().expect("uri");
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

/// An ML-DSA-87 key's own `did:key`: 3,552 characters at most, over 0.1's
/// 2,048 and within 0.2's 4,096.
fn ml_dsa_87_did_key() -> String {
    use vta_signing::Signer as _;
    let did =
        vta_signing::SigningSecret::ml_dsa_from_seed(vta_signing::Algorithm::MlDsa87, &[9; 32])
            .expect("an ML-DSA-87 key")
            .public_key()
            .to_did_key();
    assert!(
        (MAX_DID_LEN_0_1 + 1..=MAX_DID_LEN_0_2).contains(&did.len()),
        "{}",
        did.len()
    );
    did
}

#[tokio::test]
async fn an_ml_dsa_87_did_key_resolves_at_0_2_and_is_refused_at_0_1() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let did = ml_dsa_87_did_key();
    let claims = crate::test_support::super_admin_claims();

    let out = handle_resolve(
        &state,
        &claims,
        task_at(
            vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2,
            json!({ "did": did }),
        ),
    )
    .await;
    let b = body(&out);
    assert_eq!(code(&out), "<success>", "{b}");
    assert_eq!(b["didDocument"]["id"], did.as_str());

    let out = handle_resolve(
        &state,
        &claims,
        task_at(
            vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1,
            json!({ "did": did }),
        ),
    )
    .await;
    let b = body(&out);
    assert_ne!(code(&out), "<success>", "0.1 admits 2,048 characters: {b}");
    assert!(b.get("didDocument").is_none());
}

#[tokio::test]
async fn a_did_one_over_each_versions_bound_is_refused() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    for (uri, bound) in [
        (
            vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2,
            MAX_DID_LEN_0_2,
        ),
        (vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_3, MAX_DID_LEN),
    ] {
        let long = format!("did:key:z{}", "a".repeat(bound - "did:key:z".len() + 1));
        assert_eq!(long.len(), bound + 1);
        let out = handle_resolve(
            &state,
            &crate::test_support::super_admin_claims(),
            task_at(uri, json!({ "did": long })),
        )
        .await;
        assert_ne!(code(&out), "<success>", "{uri}");
    }
}

// ── 0.3: 8,192-character DIDs (trust-tasks-tf #1648) ───────────────────────

/// A post-quantum `did:peer:2` — ML-DSA-87 and ML-DSA-65 keys — is over
/// 4,096 characters: it resolves at 0.3 and is refused at 0.2 and 0.1.
#[tokio::test]
async fn a_pq_client_peer_resolves_at_0_3_and_is_refused_before() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let did = crate::test_support::did_over_4096();
    assert!(
        (MAX_DID_LEN_0_2 + 1..=MAX_DID_LEN).contains(&did.len()),
        "{}",
        did.len()
    );
    let claims = crate::test_support::super_admin_claims();

    let out = handle_resolve(
        &state,
        &claims,
        task_at(
            vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_3,
            json!({ "did": did }),
        ),
    )
    .await;
    let b = body(&out);
    assert_eq!(code(&out), "<success>", "{b}");
    assert_eq!(b["didDocument"]["id"], did.as_str());

    for older in [
        vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2,
        vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1,
    ] {
        let out = handle_resolve(&state, &claims, task_at(older, json!({ "did": did }))).await;
        let b = body(&out);
        assert_ne!(code(&out), "<success>", "{older}: {b}");
        assert!(b.get("didDocument").is_none());
    }
}

/// The `maxLength` of the request's `did`, wherever the pinned schema puts it.
fn did_bound(uri: &str) -> Option<u64> {
    fn find(v: &Value) -> Option<u64> {
        match v {
            Value::Object(m) => {
                if let Some(n) = m
                    .get("properties")
                    .and_then(|p| p.get("did"))
                    .and_then(|d| d.get("maxLength"))
                    .and_then(Value::as_u64)
                {
                    return Some(n);
                }
                m.values().find_map(find)
            }
            Value::Array(a) => a.iter().find_map(find),
            _ => None,
        }
    }
    let schema: Value =
        serde_json::from_str(vti_specs::schema_index::schema_for(uri).expect("pinned"))
            .expect("JSON");
    find(&schema)
}

#[test]
fn the_did_bounds_are_the_pinned_schemas() {
    assert_eq!(
        did_bound(vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1),
        Some(MAX_DID_LEN_0_1 as u64)
    );
    assert_eq!(
        did_bound(vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2),
        Some(MAX_DID_LEN_0_2 as u64)
    );
    assert_eq!(
        did_bound(vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_3),
        Some(MAX_DID_LEN as u64)
    );
}
