//! Encoded values from a stranger are held to a length before they are
//! decoded: base58 takes time that grows with the square of the length.
//!
//! Each case is a request that somebody without an entry here can make, run
//! against the service's own router or message dispatch. It has [`ALLOWED`] to
//! be answered, far more than it needs.

use std::future::Future;
use std::time::{Duration, Instant};

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_secrets_resolver::secrets::Secret;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vta_sdk::trust_tasks as t;
use vta_service::test_support::{TestAppContext, build_test_app};

/// A request still running after this time is given up.
const GIVE_UP: Duration = Duration::from_secs(20);
const ALLOWED: Duration = Duration::from_secs(2);
/// The longest `proofValue` in base58 that `affinidi-data-integrity` decodes.
const LONGEST: usize = 16_384;
const ANY_TASK: &str = t::TASK_ACL_LIST_0_7;
const SIGN_IN: &str = t::TASK_AUTH_AUTHENTICATE_0_5;

/// Run `test` on a runtime that is left behind when it fails, since a decode
/// that is under way cannot be stopped.
fn run<F: Future<Output = Result<(), String>> + Send + 'static>(test: F) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(16 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap();
    let (done, result) = std::sync::mpsc::channel();
    runtime.spawn(async move {
        let _ = done.send(test.await);
    });
    let result = result.recv_timeout(Duration::from_secs(120));
    runtime.shutdown_background();
    result.expect("the test ends").unwrap();
}

/// What `request` answers, if it does so within [`ALLOWED`].
async fn timed<T: Send + 'static>(
    what: &str,
    request: impl Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    let started = Instant::now();
    let answer = tokio::time::timeout(GIVE_UP, tokio::spawn(request)).await;
    let took = started.elapsed();
    eprintln!("{what}: {took:?}");
    match answer {
        Ok(Ok(answer)) if took < ALLOWED => Ok(answer),
        Ok(Ok(_)) => Err(format!("{what}: answered after {took:?}")),
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: no answer after {took:?}")),
    }
}

/// The requests that were not answered in time or as they should be, if any.
fn all_as_expected(wrong: Vec<String>) -> Result<(), String> {
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("; "))
    }
}

/// `z` and `len` characters of base58.
fn long(len: usize) -> String {
    format!("z{}", "2".repeat(len))
}

/// A sender that this VTA does not know.
fn stranger() -> (String, Secret) {
    let mut secret = Secret::generate_ed25519(None, Some(&[0x87; 32]));
    let key = secret.get_public_keymultibase().unwrap();
    let did = format!("did:key:{key}");
    secret.id = format!("{did}#{key}");
    (did, secret)
}

/// The same with a post-quantum key, whose signatures are long.
fn pq_stranger() -> (String, Secret) {
    let mut secret = Secret::generate_ml_dsa_87(None, Some(&[0x87; 32]));
    let did = format!("did:key:{}", secret.get_public_multikey().unwrap());
    secret.id = format!("{did}#vm");
    (did, secret)
}

/// `payload` as `task`, signed by `sender`.
async fn signed(
    ctx: &TestAppContext,
    (did, secret): (String, Secret),
    task: &str,
    payload: Value,
) -> (String, Value) {
    let recipient = ctx.state.config.read().await.vta_did.clone();
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": task,
        "issuer": did,
        "recipient": recipient.unwrap_or_else(|| "did:example:vta".into()),
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    });
    let options = SignOptions::new().with_proof_purpose("authentication");
    let proof = DataIntegrityProof::sign(&doc, &secret, options)
        .await
        .unwrap();
    doc["proof"] = serde_json::to_value(proof).unwrap();
    (did, doc)
}

/// The answer to `doc`, sent by `sender` over TSP.
async fn over_tsp(
    ctx: &TestAppContext,
    what: &str,
    sender: String,
    doc: &Value,
) -> Result<Value, String> {
    let framed = vta_sdk::tsp_binding::wrap_envelope(&serde_json::to_vec(doc).unwrap());
    let state = ctx.state.clone();
    let reply = timed(&format!("{what} ({} bytes)", framed.len()), async move {
        vta_service::messaging::tsp_inbound::dispatch_one(&state, &framed, &sender).await
    })
    .await?;
    let reply: Value = serde_json::from_slice(&reply).map_err(|e| e.to_string())?;
    Ok(reply["document"]["payload"].clone())
}

#[test]
fn a_passkey_login_reads_no_overlong_key() {
    run(async {
        let (router, ctx) = build_test_app().await;
        {
            let mut config = ctx.state.config.write().await;
            config.services.webauthn = true;
            config.public_url = Some("https://vta.example".into());
        }
        let did = "did:web:stranger.example";
        let vm = format!("{did}#passkey");
        let mut wrong = Vec::new();
        for len in [65_000, 200_000] {
            let document = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": vm, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": long(len),
                }],
                "authentication": [vm],
            });
            let mut resolver = ctx.state.did_resolver.clone().unwrap();
            resolver
                .add_did_document(did, serde_json::from_value(document).unwrap())
                .await;
            let body = json!({
                "sessionId": "none", "credentialId": "AA", "authenticatorData": "AA",
                "clientDataJSON": "AA", "signature": "AA", "verificationMethod": vm,
            });
            let request = Request::post("/auth/passkey-login/finish")
                .header("content-type", "application/json")
                .header("x-forwarded-for", "203.0.113.20")
                .body(Body::from(body.to_string()))
                .unwrap();
            let router = router.clone();
            let answer = timed(&format!("passkey login, key of {len}"), async move {
                let answer = router.oneshot(request).await.unwrap();
                let status = answer.status();
                (
                    status,
                    answer.into_body().collect().await.unwrap().to_bytes(),
                )
            })
            .await;
            match answer {
                Ok((status, body)) => assert_eq!(status, 401, "{body:?}"),
                Err(e) => wrong.push(e),
            }
        }
        all_as_expected(wrong)
    });
}

/// A sign-in document is held to one size on every transport, before its proof
/// is read.
#[test]
fn a_sign_in_document_over_a_message_is_held_to_the_size_over_https() {
    run(async {
        let (_router, ctx) = build_test_app().await;
        let (sender, mut doc) = signed(
            &ctx,
            stranger(),
            SIGN_IN,
            json!({ "sessionId": "session", "challenge": "challenge" }),
        )
        .await;
        let mut wrong = Vec::new();
        for len in [65_536, 200_000, 1_000_000] {
            doc["proof"]["proofValue"] = json!(long(len));
            match over_tsp(&ctx, "sign-in", sender.clone(), &doc).await {
                Ok(answer) if answer["code"] == "malformedRequest" => assert!(
                    answer["message"].as_str().unwrap().contains("65536"),
                    "{answer}"
                ),
                Ok(answer) => wrong.push(format!("{len}: {answer}")),
                Err(e) => wrong.push(e),
            }
        }
        all_as_expected(wrong)
    });
}

/// The signature of any request has a length, whoever sends it.
#[test]
#[ignore = "needs affinidi-data-integrity 0.11.2"]
fn a_request_over_a_message_reads_no_overlong_signature() {
    run(async {
        let (_router, ctx) = build_test_app().await;
        let (sender, mut doc) = signed(&ctx, stranger(), ANY_TASK, json!({})).await;
        let mut wrong = Vec::new();
        for len in [LONGEST - 1, LONGEST, 200_000, 1_000_000] {
            doc["proof"]["proofValue"] = json!(long(len));
            match over_tsp(&ctx, "request", sender.clone(), &doc).await {
                Ok(answer) if answer["code"] == "proofInvalid" => {}
                Ok(answer) => wrong.push(format!("{len}: {answer}")),
                Err(e) => wrong.push(e),
            }
        }
        all_as_expected(wrong)
    });
}

/// A proof set is counted before the first of its proofs is verified.
#[test]
fn a_proof_set_is_counted_before_it_is_verified() {
    run(async {
        let (_router, ctx) = build_test_app().await;
        let (sender, mut doc) = signed(&ctx, pq_stranger(), ANY_TASK, json!({})).await;
        let proof = doc["proof"].clone();
        let one = over_tsp(&ctx, "one proof", sender.clone(), &doc).await?;
        assert_eq!(one["code"], "permissionDenied", "{one}");
        doc["proof"] = json!(vec![proof.clone(); 8]);
        let eight = over_tsp(&ctx, "eight proofs", sender.clone(), &doc).await?;
        assert_eq!(eight["code"], "permissionDenied", "{eight}");
        let fit = 1_000_000 / proof.to_string().len();
        let mut wrong = Vec::new();
        for many in [fit, 9] {
            doc["proof"] = json!(vec![proof.clone(); many]);
            let what = format!("{many} proofs");
            match over_tsp(&ctx, &what, sender.clone(), &doc).await {
                Ok(answer) if answer["code"] == "proofInvalid" => {}
                Ok(answer) => wrong.push(format!("{what}: {answer}")),
                Err(e) => wrong.push(e),
            }
        }
        all_as_expected(wrong)
    });
}

/// The proofs of a credential are counted too: a verifier reads every one of
/// them to say what is wrong with each.
#[test]
fn a_credentials_proofs_are_counted_before_they_are_verified() {
    run(async {
        let (_router, ctx) = build_test_app().await;
        let (did, secret) = stranger();
        let proof = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": secret.id,
            "proofPurpose": "assertionMethod",
            "created": "2026-01-01T00:00:00Z",
            "proofValue": long(LONGEST - 1),
        });
        for many in [1, 8, 9, 60] {
            let credential = json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": ["VerifiableCredential", "MembershipCredential"],
                "issuer": did,
                "validFrom": "2026-01-01T00:00:00Z",
                "credentialSubject": { "id": did },
                "proof": vec![proof.clone(); many],
            });
            let (sender, doc) = signed(
                &ctx,
                (did.clone(), secret.clone()),
                "https://trusttasks.org/spec/credential-exchange/issue/0.1",
                json!({ "credential_response": { "credential": credential } }),
            )
            .await;
            let what = format!("credential with {many} proofs");
            let answer = over_tsp(&ctx, &what, sender, &doc).await?;
            eprintln!("{what}: {answer}");
            assert!(answer["code"].is_string(), "{answer}");
        }
        Ok(())
    });
}

/// A signer's document has a number of keys, too: those it lists are all read
/// to find which algorithms the signer publishes.
#[test]
#[ignore = "needs an affinidi-did-common that limits the keys of a document"]
fn a_signers_document_is_held_to_a_number_of_keys() {
    run(async {
        let (_router, ctx) = build_test_app().await;
        let mut wrong = Vec::new();
        for listed in [1, 7, 1_000, 25_000] {
            let did = format!("did:web:stranger{listed}.example");
            let mut secret = Secret::generate_ed25519(None, Some(&[0x87; 32]));
            secret.id = format!("{did}#own");
            let mut keys = vec![secret.id.clone()];
            keys.extend(vec![format!("{did}#long"); listed]);
            let document = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": secret.id, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": secret.get_public_keymultibase().unwrap(),
                }, {
                    "id": format!("{did}#long"), "type": "Multikey", "controller": did,
                    "publicKeyMultibase": long(8_000),
                }],
                "authentication": keys,
            });
            let size = document.to_string().len();
            let mut resolver = ctx.state.did_resolver.clone().unwrap();
            resolver
                .add_did_document(&did, serde_json::from_value(document).unwrap())
                .await;
            let (sender, doc) = signed(&ctx, (did, secret), ANY_TASK, json!({})).await;
            let what = format!("document of {size} listing {listed} long keys");
            match over_tsp(&ctx, &what, sender, &doc).await {
                Ok(answer) => {
                    eprintln!("{what}: {answer}");
                    assert!(answer["code"].is_string(), "{answer}");
                }
                Err(e) => wrong.push(e),
            }
        }
        all_as_expected(wrong)
    });
}

/// Other requests are answered while one such document is refused.
#[test]
fn other_requests_are_answered_beside_one() {
    other_requests_are_answered(1);
}

/// And while as many are refused as this runtime has threads.
#[test]
fn other_requests_are_answered_beside_four() {
    other_requests_are_answered(4);
}

fn other_requests_are_answered(beside: usize) {
    run(async move {
        let (router, ctx) = build_test_app().await;
        let (sender, mut doc) = signed(
            &ctx,
            stranger(),
            SIGN_IN,
            json!({ "sessionId": "session", "challenge": "challenge" }),
        )
        .await;
        doc["proof"]["proofValue"] = json!(long(300_000));
        let framed = vta_sdk::tsp_binding::wrap_envelope(&serde_json::to_vec(&doc).unwrap());
        for _ in 0..beside {
            let (state, framed, sender) = (ctx.state.clone(), framed.clone(), sender.clone());
            tokio::spawn(async move {
                vta_service::messaging::tsp_inbound::dispatch_one(&state, &framed, &sender).await
            });
        }
        let request = Request::get("/health").body(Body::empty()).unwrap();
        let status = timed(&format!("another request beside {beside}"), async move {
            // Until the others are under way. Counted, since this pause is
            // held up too when no thread is free.
            tokio::time::sleep(Duration::from_millis(50)).await;
            router.oneshot(request).await.unwrap().status()
        })
        .await?;
        assert_eq!(status, 200);
        Ok(())
    });
}

/// The largest document the resolver accepts: every relationship lists `own`
/// and as many other keys as it may, each its own, eight of them long.
fn largest_document(did: &str, own: &str) -> Value {
    let mut methods = vec![json!({
        "id": format!("{did}#own"), "type": "Multikey", "controller": did,
        "publicKeyMultibase": own,
    })];
    let mut document = json!({ "@context": ["https://www.w3.org/ns/did/v1"], "id": did });
    for relationship in [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ] {
        let mut listed = vec![format!("{did}#own")];
        for n in 0..63 {
            let id = format!("{did}#{relationship}-{n}");
            let len = if n < 8 { 8_180 } else { 40 };
            methods.push(json!({
                "id": id, "type": "Multikey", "controller": did,
                "publicKeyMultibase": format!("z{}{}", "2".repeat(len), 1000 + methods.len()).replace('0', "A"),
            }));
            listed.push(id);
        }
        document[relationship] = json!(listed);
    }
    document["verificationMethod"] = json!(methods);
    document
}

/// What the largest document accepted costs, and that it is accepted.
#[test]
#[ignore = "needs an affinidi-did-common that limits the keys of a document"]
fn a_signer_with_the_largest_document_is_answered() {
    run(async {
        let (_router, ctx) = build_test_app().await;
        let did = "did:web:largest.example".to_string();
        let mut secret = Secret::generate_ed25519(None, Some(&[0x87; 32]));
        secret.id = format!("{did}#own");
        let document = largest_document(&did, &secret.get_public_keymultibase().unwrap());
        let what = format!("largest document of {}", document.to_string().len());
        let mut resolver = ctx.state.did_resolver.clone().unwrap();
        resolver
            .add_did_document(&did, serde_json::from_value(document).unwrap())
            .await;
        let (sender, doc) = signed(&ctx, (did, secret), ANY_TASK, json!({})).await;
        let answer = over_tsp(&ctx, &what, sender, &doc).await?;
        assert_eq!(answer["code"], "permissionDenied", "{answer}");
        Ok(())
    });
}
