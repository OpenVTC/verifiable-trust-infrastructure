//! The pipeline's refusal paths, end to end through `Spine::receive`, with the
//! in-memory duplicate-id record and a test signer.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::StatusCode;
use serde_json::{Value, json};
use trust_tasks_rs::{SpecPolicy, TrustTask};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vti_common::error::AppError;
use vti_trust_task_server::reject::{success_response, unsupported_type_or_version};
use vti_trust_task_server::size::SizeTable;
use vti_trust_task_server::{
    ArrivalCtx, BoxFuture, Dispatcher, InMemoryAcceptedIds, ResolverProofVerifier, ResponseSigner,
    Spine, SpineHooks, Transport,
};

const ME: &str = "did:example:service";
const PING: &str = "https://trusttasks.org/spec/test/ping/0.1";
const SIGNED_PING: &str = "https://trusttasks.org/spec/test/signed-ping/0.1";
/// Answered with a bearer token, so its result is never recorded.
const TOKEN_PING: &str = "https://trusttasks.org/spec/test/token-ping/0.1";

/// Declares `proof` OPTIONAL, as a public read's specification does.
const PUBLIC_PING: &str = "https://trusttasks.org/spec/test/public-ping/0.1";

/// `SIGNED_PING` declares `proof` REQUIRED, `PUBLIC_PING` OPTIONAL; `PING`
/// declares nothing.
fn policy(type_uri: &str) -> Option<SpecPolicy> {
    let declared = |proof| SpecPolicy {
        is_bearer: false,
        is_proof_required: proof,
        is_recipient_required: true,
        is_issued_at_required: true,
    };
    match type_uri {
        SIGNED_PING => Some(declared(true)),
        PUBLIC_PING => Some(declared(false)),
        _ => None,
    }
}

struct Hooks;

#[async_trait::async_trait]
impl SpineHooks for Hooks {
    async fn recipient(&self) -> Option<String> {
        Some(ME.to_string())
    }
}

/// Routes `PING` and `SIGNED_PING`, counting executions.
#[derive(Default)]
struct Echo {
    runs: AtomicUsize,
}

impl Dispatcher for Echo {
    fn dispatch<'a>(
        &'a self,
        ctx: &'a ArrivalCtx,
        doc: TrustTask<Value>,
        type_uri: &'a str,
        _received: Arc<Value>,
    ) -> BoxFuture<'a, vti_trust_task_server::TrustTaskOutcome> {
        Box::pin(async move {
            match type_uri {
                PING | SIGNED_PING | PUBLIC_PING => {
                    self.runs.fetch_add(1, Ordering::SeqCst);
                    success_response(&doc, json!({ "signer": ctx.verified_signer }))
                }
                TOKEN_PING => {
                    let n = self.runs.fetch_add(1, Ordering::SeqCst);
                    success_response(&doc, json!({ "accessToken": format!("token-{n}") }))
                }
                other => unsupported_type_or_version(
                    &doc,
                    other,
                    [PING, SIGNED_PING, PUBLIC_PING, TOKEN_PING],
                    "node",
                ),
            }
        })
    }

    fn records_response(&self, type_uri: &str) -> bool {
        type_uri != TOKEN_PING
    }
}

/// Stamps a recognisable `proof` on every answer.
struct TestSigner;

#[async_trait::async_trait]
impl ResponseSigner for TestSigner {
    async fn sign_response_document(&self, doc: &mut Value) -> Result<(), AppError> {
        doc["proof"] = json!({ "type": "TestProof" });
        Ok(())
    }
}

struct Fixture {
    ids: InMemoryAcceptedIds,
    echo: Echo,
    verifier: ResolverProofVerifier<fn(&str) -> bool>,
    policy: fn(&str) -> Option<SpecPolicy>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            ids: InMemoryAcceptedIds::new(),
            echo: Echo::default(),
            verifier: ResolverProofVerifier::operational(TrustTaskVmResolver::from_optional(None)),
            policy,
        }
    }

    fn spine(&self) -> Spine<'_> {
        Spine::new(&self.policy, &self.verifier, &Hooks, &self.ids, &self.echo)
            .with_signer(Some(&TestSigner))
    }

    async fn send(&self, ctx: &ArrivalCtx, doc: &Value) -> (StatusCode, Value) {
        let body = serde_json::to_vec(doc).expect("serialise");
        let out = self.spine().receive(ctx, &body).await;
        let parsed = if out.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&out.body).expect("answer is JSON")
        };
        (out.status, parsed)
    }
}

fn unsigned(type_uri: &str) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": "did:example:caller",
        "recipient": ME,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_offset(),
        "payload": {},
    })
}

fn code(answer: &Value) -> Option<&str> {
    answer.pointer("/payload/code").and_then(Value::as_str)
}

/// A `did:key` and its private-key multibase from a one-byte seed.
fn holder(seed_byte: u8) -> (String, String) {
    use ed25519_dalek::SigningKey;
    let seed = [seed_byte; 32];
    let sk = SigningKey::from_bytes(&seed);
    let did = format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
    );
    let mut buf = vec![0x80, 0x26];
    buf.extend_from_slice(&seed);
    (did, multibase::encode(multibase::Base::Base58Btc, &buf))
}

async fn signed(type_uri: &str, seed: u8) -> (String, Value) {
    let (did, secret) = holder(seed);
    let doc = vta_sdk::trust_task_sign::build_signed(type_uri, json!({}), &did, &secret, ME)
        .await
        .expect("sign");
    (did, serde_json::from_str(&doc).expect("signed doc parses"))
}

#[tokio::test]
async fn a_fresh_document_is_dispatched_and_its_answer_signed() {
    let f = Fixture::new();
    let (status, answer) = f.send(&ArrivalCtx::rest(), &unsigned(PING)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["proof"]["type"], "TestProof", "{answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_stale_issued_at_is_refused_before_dispatch() {
    let f = Fixture::new();
    let mut doc = unsigned(PING);
    doc["issuedAt"] = json!(
        vta_sdk::tt_time::rfc3339_offset(
            affinidi_time::now() - std::time::Duration::from_secs(3_600)
        )
        .unwrap()
    );
    let (status, answer) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert!(status.is_client_error(), "{status}: {answer}");
    assert_eq!(code(&answer), Some("expired"), "{answer}");
    // Refusals are signed too.
    assert_eq!(answer["proof"]["type"], "TestProof", "{answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_missing_issued_at_is_refused() {
    let f = Fixture::new();
    let mut doc = unsigned(PING);
    doc.as_object_mut().expect("object").remove("issuedAt");
    let (status, answer) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert!(status.is_client_error(), "{status}: {answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_document_for_another_recipient_is_refused() {
    let f = Fixture::new();
    let mut doc = unsigned(PING);
    doc["recipient"] = json!("did:example:someone-else");
    let (status, answer) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert!(status.is_client_error(), "{status}: {answer}");
    assert_eq!(code(&answer), Some("wrongRecipient"), "{answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_required_proof_that_is_missing_is_refused() {
    let f = Fixture::new();
    let (status, answer) = f.send(&ArrivalCtx::rest(), &unsigned(SIGNED_PING)).await;
    assert!(status.is_client_error(), "{status}: {answer}");
    assert_eq!(code(&answer), Some("proofRequired"), "{answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_valid_proof_reaches_the_handler_as_the_verified_signer() {
    let f = Fixture::new();
    let (did, doc) = signed(SIGNED_PING, 7).await;
    let (status, answer) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["payload"]["signer"], json!(did), "{answer}");
}

#[tokio::test]
async fn a_tampered_proof_is_refused() {
    let f = Fixture::new();
    let (_, mut doc) = signed(SIGNED_PING, 8).await;
    doc["payload"] = json!({ "changed": true });
    let (status, answer) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert!(status.is_client_error(), "{status}: {answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_messaging_document_must_be_signed_by_its_sender() {
    let f = Fixture::new();
    // Unsigned over DIDComm: refused whatever the task declares.
    let (_, answer) = f
        .send(
            &ArrivalCtx::didcomm("did:example:caller".into()),
            &unsigned(PING),
        )
        .await;
    assert_eq!(code(&answer), Some("proofRequired"), "{answer}");

    // Signed, but by someone other than the transport's sender.
    let (_, doc) = signed(PING, 9).await;
    let ctx = ArrivalCtx {
        transport: Transport::Tsp,
        sender_did: Some("did:example:someone-else".into()),
        verified_signer: None,
    };
    let (status, answer) = f.send(&ctx, &doc).await;
    assert!(status.is_client_error(), "{status}: {answer}");
    assert_eq!(code(&answer), Some("identityMismatch"), "{answer}");

    // Signed by the sender: accepted.
    let (did, doc) = signed(PING, 10).await;
    let (status, answer) = f.send(&ArrivalCtx::didcomm(did), &doc).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 1);
}

/// A service that accepts unsigned public documents over messaging runs one
/// whose proof is OPTIONAL anonymously, as HTTPS does (VTI-OPS-021), and still
/// refuses one whose proof is REQUIRED — or whose policy is unknown.
#[tokio::test]
async fn an_unsigned_public_document_over_messaging_runs_anonymous_where_accepted() {
    let f = Fixture::new();
    let send = |doc: Value| {
        let f = &f;
        async move {
            let body = serde_json::to_vec(&doc).unwrap();
            let out = f
                .spine()
                .accepting_unsigned_optional_over_messaging()
                .receive(&ArrivalCtx::didcomm("did:example:caller".into()), &body)
                .await;
            let answer: Value = serde_json::from_slice(&out.body).unwrap();
            (out.status, answer)
        }
    };

    let (status, answer) = send(unsigned(PUBLIC_PING)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["payload"]["signer"],
        Value::Null,
        "anonymous: {answer}"
    );

    let (_, answer) = send(unsigned(SIGNED_PING)).await;
    assert_eq!(code(&answer), Some("proofRequired"), "{answer}");
    let (_, answer) = send(unsigned(PING)).await;
    assert_eq!(code(&answer), Some("proofRequired"), "{answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 1);

    // Without the option, the same public document is refused.
    let (_, answer) = f
        .send(
            &ArrivalCtx::didcomm("did:example:caller".into()),
            &unsigned(PUBLIC_PING),
        )
        .await;
    assert_eq!(code(&answer), Some("proofRequired"), "{answer}");
}

#[tokio::test]
async fn an_unrecorded_response_is_not_handed_to_a_redelivery() {
    let f = Fixture::new();
    let doc = unsigned(TOKEN_PING);
    let (first_status, first) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert_eq!(first_status, StatusCode::OK, "{first}");
    assert_eq!(first["payload"]["accessToken"], "token-0", "{first}");

    let (again_status, again) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert_eq!(
        again_status,
        StatusCode::NO_CONTENT,
        "a redelivery is acknowledged without the token: {again}"
    );
    assert_eq!(again, Value::Null, "and carries no body");
    assert_eq!(
        f.echo.runs.load(Ordering::SeqCst),
        1,
        "and is not executed twice"
    );
}

#[tokio::test]
async fn a_duplicate_is_answered_with_the_first_result_and_not_run_again() {
    let f = Fixture::new();
    let doc = unsigned(PING);
    let (first_status, first) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert_eq!(first_status, StatusCode::OK, "{first}");
    let (again_status, again) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert_eq!(again_status, StatusCode::OK, "{again}");
    assert_eq!(
        first, again,
        "a redelivery is answered with the recorded result"
    );
    assert_eq!(
        f.echo.runs.load(Ordering::SeqCst),
        1,
        "and not executed twice"
    );

    // A different document under the same id is a conflict.
    let mut other = doc.clone();
    other["payload"] = json!({ "different": true });
    let (status, answer) = f.send(&ArrivalCtx::rest(), &other).await;
    assert!(status.is_client_error(), "{status}: {answer}");
    assert_eq!(code(&answer), Some("idConflict"), "{answer}");
}

#[tokio::test]
async fn a_refused_dispatch_releases_its_id() {
    let f = Fixture::new();
    let unknown = "https://trusttasks.org/spec/test/unknown/0.1";
    let doc = unsigned(unknown);
    let (status, answer) = f.send(&ArrivalCtx::rest(), &doc).await;
    assert!(status.is_client_error(), "{status}: {answer}");
    assert_eq!(code(&answer), Some("unsupportedType"), "{answer}");
    assert!(f.ids.is_empty(), "a refused execution gives its id back");
}

#[tokio::test]
async fn an_unsupported_version_names_the_served_versions() {
    let f = Fixture::new();
    let (_, answer) = f
        .send(
            &ArrivalCtx::rest(),
            &unsigned("https://trusttasks.org/spec/test/ping/0.9"),
        )
        .await;
    assert_eq!(code(&answer), Some("unsupportedVersion"), "{answer}");
    assert_eq!(
        answer["payload"]["details"]["servedVersions"],
        json!([PING]),
        "{answer}"
    );
}

#[tokio::test]
async fn an_oversized_document_is_refused_before_it_is_parsed() {
    let f = Fixture::new();
    let table = SizeTable::new(1024, |t: &str| (t == PING).then_some(2048));
    let mut doc = unsigned(PING);
    doc["payload"] = json!({ "pad": "x".repeat(4096) });
    let body = serde_json::to_vec(&doc).expect("serialise");
    let out = f
        .spine()
        .with_size_gate(&table)
        .receive(&ArrivalCtx::rest(), &body)
        .await;
    let answer: Value = serde_json::from_slice(&out.body).expect("JSON");
    assert_eq!(code(&answer), Some("malformedRequest"), "{answer}");
    assert_eq!(answer["payload"]["details"]["maxBytes"], 2048, "{answer}");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_body_that_is_not_a_document_is_refused() {
    let f = Fixture::new();
    let out = f
        .spine()
        .receive(&ArrivalCtx::rest(), b"not a document")
        .await;
    let answer: Value = serde_json::from_slice(&out.body).expect("JSON");
    assert_eq!(code(&answer), Some("malformedRequest"), "{answer}");
}

/// The HTTPS handler serves the same pipeline.
#[tokio::test]
async fn the_https_route_serves_the_spine() {
    use tower::ServiceExt;

    struct Service(Fixture);
    impl vti_trust_task_server::http::TrustTaskService for Service {
        fn spine(&self) -> Spine<'_> {
            self.0.spine()
        }
    }

    let app = vti_trust_task_server::http::routes(Arc::new(Service(Fixture::new())));
    let request = axum::http::Request::post(vti_trust_task_server::http::TRUST_TASKS_PATH)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            serde_json::to_vec(&unsigned(PING)).expect("serialise"),
        ))
        .expect("request");
    let response = app.oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .expect("body")
        .to_bytes();
    let answer: Value = serde_json::from_slice(&bytes).expect("JSON");
    assert_eq!(answer["proof"]["type"], "TestProof", "{answer}");
}

/// SEC-4254: a document whose `id` cannot key the duplicate-id record — here
/// unsigned, so it takes the "no proof" branch — is refused `400
/// malformedRequest` before the record is touched, and the next document is
/// served as normal.
#[tokio::test]
async fn a_document_with_an_unusable_id_is_refused_before_the_record() {
    let f = Fixture::new();
    for bad in [
        String::new(),
        " ".to_string(),
        "urn:uuid:a b".to_string(),
        "urn:uuid:\n".to_string(),
        "x".repeat(257),
    ] {
        let mut doc = unsigned(PING);
        doc["id"] = json!(bad);
        let (status, answer) = f.send(&ArrivalCtx::rest(), &doc).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}: {answer}");
        assert_eq!(code(&answer), Some("malformedRequest"), "{answer}");
        assert!(
            answer.get("threadId").is_none_or(Value::is_null),
            "the refusal does not echo the id: {answer}"
        );
    }
    assert!(f.ids.is_empty(), "nothing was recorded");
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);

    let (status, answer) = f.send(&ArrivalCtx::rest(), &unsigned(PING)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(f.ids.len(), 1);
}

/// The same over messaging, for an unsigned public document the service runs
/// anonymous: the "no proof" branch never reaches the record with a bad id.
#[tokio::test]
async fn an_unsigned_messaging_document_with_an_empty_id_never_reaches_the_record() {
    let f = Fixture::new();
    let mut doc = unsigned(PUBLIC_PING);
    doc["id"] = json!("");
    let body = serde_json::to_vec(&doc).expect("serialise");
    let ctx = ArrivalCtx::didcomm("did:example:caller".into());
    let out = f
        .spine()
        .accepting_unsigned_optional_over_messaging()
        .receive(&ctx, &body)
        .await;
    assert_eq!(out.status, StatusCode::BAD_REQUEST);
    assert!(f.ids.is_empty());
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);
}

/// With the durable, store-backed record: an empty id leaves the store
/// untouched and writable, and the service keeps answering.
#[tokio::test]
async fn an_empty_id_leaves_the_store_untouched_and_serving() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
        data_dir: dir.path().to_path_buf(),
    })
    .expect("store");
    let ks = store.keyspace("accepted_ids").expect("keyspace");
    let ids = vti_trust_task_server::StoreAcceptedIds::new(ks.clone());
    let f = Fixture::new();
    let spine = || Spine::new(&f.policy, &f.verifier, &Hooks, &ids, &f.echo);

    let mut doc = unsigned(PING);
    doc["id"] = json!("");
    let out = spine()
        .receive(&ArrivalCtx::rest(), &serde_json::to_vec(&doc).unwrap())
        .await;
    assert_eq!(out.status, StatusCode::BAD_REQUEST);
    assert!(ks.prefix_keys(Vec::<u8>::new()).await.unwrap().is_empty());

    for _ in 0..2 {
        let out = spine()
            .receive(
                &ArrivalCtx::rest(),
                &serde_json::to_vec(&unsigned(PING)).unwrap(),
            )
            .await;
        assert_eq!(out.status, StatusCode::OK);
    }
    ks.probe().await.expect("the store is healthy");
}

/// An unsigned document is charged by `BudgetCharge::charge_unsigned`; a
/// refusal answers `unavailable` and spends neither the id nor a dispatch.
#[tokio::test]
async fn an_unsigned_document_is_charged_to_the_budget() {
    use vti_trust_task_server::budget::{BudgetCharge, Refused, Scope};

    struct NoStrangers;
    #[async_trait::async_trait]
    impl BudgetCharge for NoStrangers {
        async fn charge_verified(&self, _: &str, _: &str) -> Result<(), Refused> {
            Ok(())
        }
        async fn charge_unsigned(&self, _: &str) -> Result<(), Refused> {
            Err(Refused {
                scope: Scope::Unauthenticated,
                retry_after: std::time::Duration::from_secs(1),
            })
        }
    }

    let f = Fixture::new();
    let body = serde_json::to_vec(&unsigned(PING)).unwrap();
    let out = f
        .spine()
        .with_budget(Some(&NoStrangers))
        .receive(&ArrivalCtx::rest(), &body)
        .await;
    let answer: Value = serde_json::from_slice(&out.body).expect("JSON");
    assert_eq!(code(&answer), Some("unavailable"), "{answer}");
    assert!(f.ids.is_empty());
    assert_eq!(f.echo.runs.load(Ordering::SeqCst), 0);
}

struct LimitedService(Fixture, Option<vti_trust_task_server::http::RequestLimit>);

impl vti_trust_task_server::http::TrustTaskService for LimitedService {
    fn spine(&self) -> Spine<'_> {
        self.0.spine()
    }
    fn request_limit(&self) -> Option<vti_trust_task_server::http::RequestLimit> {
        self.1
    }
}

async fn post(app: &axum::Router, doc: &Value) -> axum::response::Response {
    use tower::ServiceExt;
    let request = axum::http::Request::post(vti_trust_task_server::http::TRUST_TASKS_PATH)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(serde_json::to_vec(doc).unwrap()))
        .expect("request");
    app.clone().oneshot(request).await.expect("response")
}

/// The HTTPS route refuses an unusable id `400` and goes on serving.
#[tokio::test]
async fn the_https_route_refuses_an_empty_id_and_keeps_serving() {
    let app = vti_trust_task_server::http::routes(Arc::new(LimitedService(Fixture::new(), None)));
    let mut doc = unsigned(PING);
    doc["id"] = json!("");
    assert_eq!(post(&app, &doc).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(post(&app, &unsigned(PING)).await.status(), StatusCode::OK);
}

/// The HTTPS route holds requests to the service's limit, refused with
/// `Retry-After` before the spine runs.
#[tokio::test]
async fn the_https_route_holds_requests_to_the_limit() {
    use std::num::NonZeroU32;
    let one = NonZeroU32::new(1).unwrap();
    let service = Arc::new(LimitedService(
        Fixture::new(),
        Some(vti_trust_task_server::http::RequestLimit {
            per_sec: one,
            burst: one,
        }),
    ));
    let app = vti_trust_task_server::http::routes(service.clone());
    assert_eq!(post(&app, &unsigned(PING)).await.status(), StatusCode::OK);
    let refused = post(&app, &unsigned(PING)).await;
    assert_ne!(refused.status(), StatusCode::OK);
    assert!(
        refused
            .headers()
            .contains_key(axum::http::header::RETRY_AFTER)
    );
    let bytes = http_body_util::BodyExt::collect(refused.into_body())
        .await
        .expect("body")
        .to_bytes();
    let answer: Value = serde_json::from_slice(&bytes).expect("JSON");
    assert_eq!(code(&answer), Some("unavailable"), "{answer}");
    assert_eq!(service.0.echo.runs.load(Ordering::SeqCst), 1);
}

/// The default is on, and generous.
#[test]
fn the_https_route_is_limited_by_default() {
    use vti_trust_task_server::http::{RequestLimit, TrustTaskService};
    struct Plain(Fixture);
    impl TrustTaskService for Plain {
        fn spine(&self) -> Spine<'_> {
            self.0.spine()
        }
    }
    assert_eq!(
        Plain(Fixture::new()).request_limit(),
        Some(RequestLimit::DEFAULT)
    );
}
