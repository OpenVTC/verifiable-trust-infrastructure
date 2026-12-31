//! OpenID4VP wallet sessions end to end (#1988):
//! `vtc/join-requests/wallet-session/{start,status}/0.1` on the signed door,
//! and a wallet's two calls — `request_uri` and `response_uri` — over HTTPS.
//!
//! The wallet here is the test: it fetches the request object, checks it is
//! signed by the verifier identity's published key, builds an SD-JWT VC
//! presentation bound to the request's nonce and `client_id`, encrypts the
//! response to the key the request published, and posts it.

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_oid4vc_core::jwe::{ContentEncryption, encrypt_compact};
use affinidi_sd_jwt::error::SdJwtError;
use affinidi_sd_jwt::hasher::Sha256Hasher;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::SystemTime;
use tower::ServiceExt;
use uuid::Uuid;
use vtc_service::clock;

use vta_sdk::protocols::join_requests as jr;
use vta_sdk::protocols::join_requests::{
    JOIN_REQUEST_WALLET_SESSION_START_TYPE as START,
    JOIN_REQUEST_WALLET_SESSION_STATUS_TYPE as STATUS,
    wallet_session::{start::v0_1 as start, status::v0_1 as status},
};
use vtc_service::join::JoinStatus;
use vtc_service::oid4vp::VerifierIdentityRecord;
use vtc_service::schemas::accepts::{AcceptsCriterion, Admission, CredentialIssuers};
use vtc_service::test_support::{
    TEST_VERIFIER_DID, TestVtc, oid4vp_test_eudi_identity, oid4vp_test_identity,
};

const PUBLIC_URL: &str = "https://vtc.example";
const VCT: &str = "https://example.org/credentials/residence-permit";
const APPLICANT_SEED: [u8; 32] = [0x41; 32];

struct Fixture {
    vtc: TestVtc,
    /// The `requirementsDigest` of the `residence` criterion.
    digest: String,
}

async fn fixture_with(identities: Vec<VerifierIdentityRecord>) -> Fixture {
    fixture_trusting(identities, None).await
}

/// A fixture whose `[oid4vp] x509_trust_anchors` is `anchor_pem`.
async fn fixture_trusting(
    identities: Vec<VerifierIdentityRecord>,
    anchor_pem: Option<&str>,
) -> Fixture {
    let mut builder = TestVtc::builder()
        .with_audit(true)
        .with_public_url(PUBLIC_URL);
    for identity in identities {
        builder = builder.with_oid4vp_identity(identity);
    }
    if let Some(pem) = anchor_pem {
        builder = builder.with_x509_trust_anchor_pem(pem);
    }
    fixture_built(builder).await
}

/// The criterion and its policies, over a VTC `builder` makes.
async fn fixture_built(builder: vtc_service::test_support::TestVtcBuilder) -> Fixture {
    fixture_built_with(builder, None).await
}

/// [`fixture_built`], the criterion's query carrying `trusted_authorities`.
async fn fixture_built_with(
    builder: vtc_service::test_support::TestVtcBuilder,
    trusted_authorities: Option<Value>,
) -> Fixture {
    let vtc = builder.build().await;
    // The join decision runs the active `join` policy, as `server::run`
    // installs it.
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .expect("install default policies");
    vtc_service::schemas::store_schema(
        &vtc.state.schemas_ks,
        &vtc_service::schemas::SchemaEntry {
            type_uri: VCT.into(),
            dtg_type: None,
            credential_schema: None,
            kind: vtc_service::schemas::SchemaKind::Accepts,
            description: None,
            created_at: SystemTime::now(),
            created_by_did: "did:key:zAdmin".into(),
        },
    )
    .await
    .expect("register the credential type");
    let mut criterion = AcceptsCriterion::new("residence", Admission::Review, "did:key:zAdmin");
    criterion.query = Some(json!({
        "credentials": [{
            "id": "residence",
            "format": "dc+sd-jwt",
            "meta": { "vct_values": [VCT] },
            "claims": [{ "path": ["givenName"] }]
        }]
    }));
    if let Some(authorities) = trusted_authorities {
        criterion.query.as_mut().unwrap()["credentials"][0]["trusted_authorities"] = authorities;
    }
    criterion.credential_issuers = Some(CredentialIssuers::Any);
    let stored = vtc_service::schemas::accepts::store_accepts(&vtc.state.schemas_ks, &criterion)
        .await
        .expect("store the criterion");
    let digest = vtc_service::join::ops::manifest::manifest_criterion(stored)
        .expect("served criterion")
        .digest;
    Fixture { vtc, digest }
}

async fn fixture() -> Fixture {
    fixture_with(vec![oid4vp_test_identity("swiyu", 0x31)]).await
}

/// [`fixture`], over a VTC that can issue what an admission earns, with the
/// credential types a VTC registers at boot.
async fn admitting_fixture() -> Fixture {
    let signer = vtc_service::credentials::LocalSigner::from_ed25519_seed(
        "did:webvh:vtc.example.com:abc".into(),
        &[0xCC; 32],
    );
    let f = fixture_built(
        TestVtc::builder()
            .with_audit(true)
            .with_public_url(PUBLIC_URL)
            .with_oid4vp_identity(oid4vp_test_identity("swiyu", 0x31))
            .with_credential_signer(std::sync::Arc::new(signer)),
    )
    .await;
    for purpose in [
        affinidi_status_list::StatusPurpose::Revocation,
        affinidi_status_list::StatusPurpose::Suspension,
    ] {
        let url = format!("{PUBLIC_URL}/v1/status-lists/{purpose}");
        vtc_service::status_list::ensure_initial(&f.vtc.state.status_lists_ks, purpose, url)
            .await
            .unwrap();
    }
    vtc_service::schemas::defaults::seed_default_issues(&f.vtc.state.schemas_ks)
        .await
        .unwrap();
    f
}

/// A signed Trust Task document from the applicant key `seed`.
async fn signed(seed: &[u8; 32], typ: &str, payload: Value) -> Value {
    let mut secret = Secret::generate_ed25519(None, Some(seed));
    let pub_mb = secret.get_public_keymultibase().unwrap();
    let did = format!("did:key:{pub_mb}");
    secret.id = format!("{did}#{pub_mb}");
    let mut doc = json!({
        "type": typ,
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "issuer": did,
        "recipient": vtc_service::test_support::TEST_VTC_DID,
        "issuedAt": clock::secs(SystemTime::now()),
        "expiresAt": "2099-01-01T00:00:00Z",
        "payload": payload,
    });
    let proof = DataIntegrityProof::sign(&doc, &secret, SignOptions::new())
        .await
        .unwrap();
    doc.as_object_mut()
        .unwrap()
        .insert("proof".into(), serde_json::to_value(proof).unwrap());
    doc
}

fn applicant_did(seed: &[u8; 32]) -> String {
    let secret = Secret::generate_ed25519(None, Some(seed));
    format!("did:key:{}", secret.get_public_keymultibase().unwrap())
}

async fn send(router: &axum::Router, req: Request<Body>) -> (StatusCode, String, Vec<u8>) {
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let content_type = res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, content_type, bytes)
}

async fn post_tt(f: &Fixture, doc: Value) -> (StatusCode, Value) {
    let req = Request::post("/v1/trust-tasks")
        .header("content-type", "application/json")
        .body(Body::from(doc.to_string()))
        .unwrap();
    let (status, _, bytes) = send(&f.vtc.router, req).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no payload.code in {doc}"))
}

async fn start_session(f: &Fixture, seed: &[u8; 32], payload: Value) -> (StatusCode, Value) {
    let doc = signed(seed, START, payload).await;
    post_tt(f, doc).await
}

async fn session_status(f: &Fixture, seed: &[u8; 32], session_id: &str) -> (StatusCode, Value) {
    let doc = signed(seed, STATUS, json!({ "sessionId": session_id })).await;
    post_tt(f, doc).await
}

async fn get_request_object(f: &Fixture, session_id: &str) -> (StatusCode, String, Vec<u8>) {
    let req = Request::get(format!("/v1/oid4vp/request/{session_id}"))
        .body(Body::empty())
        .unwrap();
    send(&f.vtc.router, req).await
}

async fn post_response(f: &Fixture, session_id: &str, form: String) -> (StatusCode, Value) {
    let req = Request::post(format!("/v1/oid4vp/response/{session_id}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let (status, _, bytes) = send(&f.vtc.router, req).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn decode_segment(jws: &str, n: usize) -> Value {
    let segment = jws.split('.').nth(n).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
}

// ── the wallet ──

struct Es256Signer {
    private: Vec<u8>,
    /// An `x5c` chain to name the key by, for an issuer known by a
    /// certificate.
    x5c: Option<Vec<String>>,
}
impl affinidi_sd_jwt::signer::JwtSigner for Es256Signer {
    fn algorithm(&self) -> &str {
        "ES256"
    }
    fn key_id(&self) -> Option<&str> {
        None
    }
    fn sign_jwt(&self, header: &Value, payload: &Value) -> Result<String, SdJwtError> {
        let mut header = header.clone();
        if let Some(chain) = &self.x5c {
            header["x5c"] = json!(chain);
        }
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let input = format!("{}.{}", enc(&header), enc(payload));
        let sig = affinidi_crypto::p256::sign(&self.private, input.as_bytes())
            .map_err(|e| SdJwtError::Verification(e.to_string()))?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)))
    }
}

fn p256(seed: u8) -> (Vec<u8>, Value, String) {
    let kp = affinidi_crypto::p256::generate(Some(&[seed; 32])).unwrap();
    let mut jwk = serde_json::to_value(&kp.jwk).unwrap();
    jwk.as_object_mut().unwrap().remove("d");
    let did = vta_sdk::jws::JwsKey::from_jwk(&jwk).unwrap().did_key();
    (kp.private_bytes.clone(), jwk, did)
}

/// An SD-JWT VC of type `vct` from a P-256 `did:key` issuer, bound to a P-256
/// holder, presented to `aud` under `nonce`. Returns `(holder_did, presentation)`.
fn presentation(vct: &str, aud: &str, nonce: &str) -> (String, String) {
    let (_, _, issuer_did) = p256(0x51);
    presentation_by(vct, aud, nonce, &issuer_did, None)
}

/// [`presentation`] from the P-256 key of seed `0x51`, issued as `iss` and —
/// for an issuer known by a certificate — naming its key by `x5c`.
fn presentation_by(
    vct: &str,
    aud: &str,
    nonce: &str,
    iss: &str,
    x5c: Option<Vec<String>>,
) -> (String, String) {
    presentation_claiming(vct, aud, nonce, iss, x5c, &json!({}))
}

/// [`presentation_by`], the credential also stating `extra`'s members.
fn presentation_claiming(
    vct: &str,
    aud: &str,
    nonce: &str,
    iss: &str,
    x5c: Option<Vec<String>>,
    extra: &Value,
) -> (String, String) {
    use affinidi_sd_jwt::holder::{KbJwtInput, present, select_disclosures};
    let now = SystemTime::now();
    let iat = clock::unix_secs(now) as u64;
    let (issuer_priv, _, _) = p256(0x51);
    let issuer_did = iss;
    let (holder_priv, holder_jwk, holder_did) = p256(0x52);
    let mut claims = json!({
        "iss": issuer_did, "vct": vct, "iat": iat,
        "exp": clock::unix_secs(now + clock::hours(1)), "givenName": "Alice"
    });
    // A member named `~key` is selectively disclosable, and left out.
    let mut hidden = vec!["givenName"];
    for (key, value) in extra.as_object().into_iter().flatten() {
        let name = key.trim_start_matches('~');
        claims[name] = value.clone();
        if name != key {
            hidden.push(name);
        }
    }
    let hasher = Sha256Hasher;
    let sd = affinidi_sd_jwt::issuer::issue(
        &claims,
        &json!({ "_sd": hidden }),
        &Es256Signer {
            private: issuer_priv,
            x5c,
        },
        &hasher,
        Some(&holder_jwk),
    )
    .unwrap();
    let selected = select_disclosures(&sd, &["givenName"]);
    let holder = Es256Signer {
        private: holder_priv,
        x5c: None,
    };
    let kb = KbJwtInput {
        audience: aud,
        nonce,
        signer: &holder,
        iat,
    };
    let p = present(&sd, &selected, Some(&kb), &hasher).unwrap();
    (holder_did, p.serialize())
}

/// What a wallet posts: the authorization response encrypted to the request
/// object's response key.
fn encrypted_response(request: &Value, plaintext: &Value) -> String {
    let key = &request["client_metadata"]["jwks"]["keys"][0];
    let jwe = encrypt_compact(
        &serde_json::to_vec(plaintext).unwrap(),
        key,
        ContentEncryption::A256Gcm,
        b"",
        b"",
    )
    .unwrap();
    // A compact JWE is base64url and dots: nothing to percent-encode.
    format!("response={jwe}")
}

/// The whole round trip: an applicant opens a session, a wallet fetches the
/// signed request and answers it, and the applicant reads the evidence —
/// which names the wallet's key beside the applicant and carries no claim.
#[tokio::test]
async fn a_wallet_presentation_becomes_evidence_the_applicant_can_read() {
    let f = fixture().await;

    let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let started: start::Response = serde_json::from_value(body["payload"].clone()).unwrap();
    let client_id = format!("decentralized_identifier:{TEST_VERIFIER_DID}");
    assert_eq!(started.client_id.as_str(), client_id);
    let session_id = started.session_id.to_string();
    let request_uri = format!("{PUBLIC_URL}/v1/oid4vp/request/{session_id}");
    let expected_uri = format!(
        "swiyu-verify://?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &client_id)
            .append_pair("request_uri", &request_uri)
            .finish()
    );
    assert_eq!(started.wallet_uri.as_str(), expected_uri);
    // Consumer rule 6: the criterion's query, unchanged.
    assert_eq!(
        Value::Object(started.dcql_query.clone())["credentials"][0]["meta"]["vct_values"][0],
        VCT
    );

    let (code, _) = session_status(&f, &APPLICANT_SEED, &session_id).await;
    assert_eq!(code, StatusCode::OK);

    // The wallet fetches the request object: a JAR signed by the identity's
    // published key, in swiyu's profile.
    let (code, content_type, bytes) = get_request_object(&f, &session_id).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(content_type, "application/oauth-authz-req+jwt");
    let jar = String::from_utf8(bytes).unwrap();
    let header = decode_segment(&jar, 0);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "oauth-authz-req+jwt");
    assert_eq!(header["kid"], format!("{TEST_VERIFIER_DID}#verifier-key-1"));
    assert_eq!(
        header["profile_version"],
        "swiss-profile-verification:1.0.0"
    );
    let identity = oid4vp_test_identity("swiyu", 0x31);
    let request = vta_sdk::jws::JwsKey::from_jwk(&identity.public_jwk)
        .unwrap()
        .verify_compact(&jar)
        .expect("the request object verifies under the published key");
    assert_eq!(request["client_id"], client_id);
    assert_eq!(request["response_mode"], "direct_post.jwt");
    assert_eq!(
        request["response_uri"],
        format!("{PUBLIC_URL}/v1/oid4vp/response/{session_id}")
    );
    assert_eq!(request["aud"], "https://self-issued.me/v2");
    assert_eq!(
        request["client_metadata"]["encrypted_response_enc_values_supported"],
        json!(["A256GCM"])
    );

    // Answered once (consumer rule 7).
    let (code, _, _) = get_request_object(&f, &session_id).await;
    assert_eq!(code, StatusCode::NOT_FOUND);

    let (code, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["payload"]["state"], "requestRetrieved");

    // The wallet answers.
    let nonce = request["nonce"].as_str().unwrap();
    let (holder_did, vp) = presentation(VCT, &client_id, nonce);
    let form = encrypted_response(
        &request,
        &json!({ "vp_token": { "residence": [vp] }, "state": request["state"] }),
    );
    let (code, body) = post_response(&f, &session_id, form.clone()).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body, json!({}));

    // One response per session.
    let (code, body) = post_response(&f, &session_id, form).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // The applicant reads the evidence.
    let (code, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let read: status::Response = serde_json::from_value(body["payload"].clone()).unwrap();
    assert_eq!(read.state, status::ResponseState::Presented);
    let evidence = read.evidence.expect("evidence when presented");
    assert!(evidence.satisfied);
    assert_eq!(evidence.holder.as_str(), holder_did);
    assert_ne!(evidence.holder.as_str(), applicant_did(&APPLICANT_SEED));
    assert_eq!(evidence.credentials.len(), 1);
    assert_eq!(
        evidence.credentials[0].credential_query_id.as_str(),
        "residence"
    );
    assert_eq!(evidence.credentials[0].format.as_str(), "dc+sd-jwt");
    assert_eq!(
        evidence.credentials[0].vct.as_deref().map(|v| v.as_str()),
        Some(VCT)
    );
    assert!(
        evidence.held_until.is_some(),
        "no requestId: held for a submission"
    );
    // Status consumer rule 4: no claim value, anywhere.
    assert!(!body.to_string().contains("Alice"), "{body}");

    // Somebody else holding the session id learns nothing.
    let (code, body) = session_status(&f, &[0x42; 32], &session_id).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        tt_error_code(&body),
        jr::WALLET_SESSION_STATUS_ERR_NOT_FOUND
    );
}

/// A VTA standing in for `keys/sign-jws`: it holds the key, sets `alg` itself,
/// and records what it was asked to sign.
struct FakeVta {
    signer: vtc_service::oid4vp::LocalP256Signer,
    asked: std::sync::Mutex<Vec<(String, serde_json::Map<String, Value>)>>,
}

#[async_trait::async_trait]
impl vtc_service::oid4vp::VtaJwsSigner for FakeVta {
    async fn sign_jws(
        &self,
        key_id: &str,
        _key_owner: Option<&str>,
        header: serde_json::Map<String, Value>,
        claims: serde_json::Map<String, Value>,
    ) -> Result<String, vti_common::error::AppError> {
        use vtc_service::oid4vp::VerifierSigner;
        self.asked
            .lock()
            .unwrap()
            .push((key_id.to_string(), header.clone()));
        self.signer.sign_jws(header, claims).await
    }
}

/// A swiyu identity whose key the VTA keeps: the VTC holds no private key, the
/// request object is signed by the VTA through `keys/sign-jws`, and a wallet
/// verifies it under the identity's published key as before.
#[tokio::test]
async fn a_vta_held_identity_signs_its_request_object_through_the_vta() {
    let cached = oid4vp_test_identity("swiyu", 0x31);
    let vta = std::sync::Arc::new(FakeVta {
        signer: vtc_service::oid4vp::LocalP256Signer::from_record(&cached).unwrap(),
        asked: Default::default(),
    });
    let mut held = cached.clone();
    held.private_key_multibase = None;
    held.vta_key_id = Some("swiyu-verifier-p256".into());
    let f = fixture_built(
        TestVtc::builder()
            .with_audit(true)
            .with_public_url(PUBLIC_URL)
            .with_oid4vp_identity(held)
            .with_vta_link(vta.clone()),
    )
    .await;

    let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
    let (code, _, bytes) = get_request_object(&f, &session_id).await;
    assert_eq!(code, StatusCode::OK);
    let jar = String::from_utf8(bytes).unwrap();
    let request = vta_sdk::jws::JwsKey::from_jwk(&cached.public_jwk)
        .unwrap()
        .verify_compact(&jar)
        .expect("the request object verifies under the published key");
    assert_eq!(
        request["client_id"],
        format!("decentralized_identifier:{TEST_VERIFIER_DID}")
    );

    let asked = vta.asked.lock().unwrap();
    assert_eq!(asked.len(), 1, "one keys/sign-jws per request object");
    let (key_id, header) = &asked[0];
    assert_eq!(key_id, "swiyu-verifier-p256");
    assert!(!header.contains_key("alg"), "the VTA sets alg: {header:?}");
    assert_eq!(header["typ"], "oauth-authz-req+jwt");
    assert_eq!(header["kid"], format!("{TEST_VERIFIER_DID}#verifier-key-1"));
}

/// A swiyu identity's trust statements ride in `verifier_info`, the identity
/// statement first and an expired one left out (Trust Protocol 2.0).
#[tokio::test]
async fn a_swiyu_identity_carries_its_current_trust_statements() {
    use vtc_service::oid4vp::trust_statement::{IDENTITY_TYP, PROTECTED_VERIFICATION_TYP};
    let statement = |typ: &str, exp: i64| {
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap());
        format!(
            "{}.{}.c2ln",
            enc(json!({ "typ": typ, "alg": "ES256" })),
            enc(json!({ "sub": TEST_VERIFIER_DID, "exp": exp, "jti": typ }))
        )
    };
    let now = clock::unix_secs(SystemTime::now());
    let identity_ts = statement(IDENTITY_TYP, now + 3600);
    let mut swiyu = oid4vp_test_identity("swiyu", 0x31);
    swiyu.verifier_info = Some(vec![
        json!({ "format": "jwt", "data": identity_ts }),
        json!({ "format": "jwt", "data": statement(PROTECTED_VERIFICATION_TYP, now - 1) }),
    ]);
    let f = fixture_with(vec![swiyu]).await;

    let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let session_id = body["payload"]["sessionId"].as_str().unwrap();
    let (_, _, bytes) = get_request_object(&f, session_id).await;
    let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
    // The identity statement first; the expired one left out.
    assert_eq!(
        request["verifier_info"],
        json!([{ "format": "jwt", "data": identity_ts }]),
        "{request}"
    );
}

/// An EUDI identity beside the swiyu one: a start naming `x509_hash` gets a
/// request signed by the access certificate's key, carrying its chain as
/// `x5c` and the registration certificate in `verifier_info`, and a wallet
/// that binds its presentation to that `client_id` is accepted.
#[tokio::test]
async fn an_eudi_wallet_is_asked_under_the_access_certificate() {
    let mut eudi = oid4vp_test_eudi_identity("eudi", 0x61);
    eudi.verifier_info = Some(vec![
        json!({ "format": "jwt", "data": "eyJ.registration.cert" }),
    ]);
    let client_id = eudi.client_id().expect("a certificate is installed");
    assert!(client_id.starts_with("x509_hash:"), "{client_id}");
    let f = fixture_with(vec![oid4vp_test_identity("swiyu", 0x31), eudi.clone()]).await;

    let (code, body) = start_session(
        &f,
        &APPLICANT_SEED,
        json!({ "criterion": f.digest, "clientIdPrefix": "x509_hash" }),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let started: start::Response = serde_json::from_value(body["payload"].clone()).unwrap();
    assert_eq!(started.client_id.as_str(), client_id);
    assert!(
        started.wallet_uri.starts_with("haip-vp://?"),
        "{}",
        started.wallet_uri.as_str()
    );
    let session_id = started.session_id.to_string();

    let (code, _, bytes) = get_request_object(&f, &session_id).await;
    assert_eq!(code, StatusCode::OK);
    let jar = String::from_utf8(bytes).unwrap();
    let header = decode_segment(&jar, 0);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["x5c"], json!(eudi.x5c));
    assert!(header.get("kid").is_none(), "{header}");
    assert!(header.get("profile_version").is_none(), "{header}");
    let request = vta_sdk::jws::JwsKey::from_jwk(&eudi.public_jwk)
        .unwrap()
        .verify_compact(&jar)
        .expect("the request object verifies under the certified key");
    assert_eq!(request["client_id"], client_id);
    assert_eq!(request["verifier_info"], json!(eudi.verifier_info));
    assert_eq!(
        request["client_metadata"]["encrypted_response_enc_values_supported"],
        json!(["A128GCM", "A256GCM"])
    );

    let nonce = request["nonce"].as_str().unwrap();
    let (_, vp) = presentation(VCT, &client_id, nonce);
    let form = encrypted_response(
        &request,
        &json!({ "vp_token": { "residence": [vp] }, "state": request["state"] }),
    );
    let (code, body) = post_response(&f, &session_id, form).await;
    assert_eq!(code, StatusCode::OK, "{body}");

    let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
    assert_eq!(body["payload"]["state"], "presented", "{body}");
}

const X509_ISSUER: &str = "https://pid.example.org";

/// The `x5c` of a certificate a test CA issued for the presentations' issuer
/// key (seed `0x51`), naming `pid.example.org`, and that CA's PEM.
fn x509_issuer_chain(ca_seed: u8) -> (Vec<String>, String) {
    use base64::engine::general_purpose::STANDARD;
    let issuer_key = oid4vp_test_identity("issuer", 0x51);
    let (leaf, ca) =
        vtc_service::oid4vp::x509::issue_for_test_with(&issuer_key, ca_seed, &["pid.example.org"]);
    (vec![STANDARD.encode(leaf.der())], ca.pem())
}

/// Present into a fresh session; returns the session's final status payload.
async fn present_once(f: &Fixture, vp_for: impl Fn(&str, &str) -> String) -> Value {
    let client_id = format!("decentralized_identifier:{TEST_VERIFIER_DID}");
    let (_, body) = start_session(f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
    let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
    let (_, _, bytes) = get_request_object(f, &session_id).await;
    let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
    let vp = vp_for(&client_id, request["nonce"].as_str().unwrap());
    let form = encrypted_response(
        &request,
        &json!({ "vp_token": { "residence": [vp] }, "state": request["state"] }),
    );
    post_response(f, &session_id, form).await;
    session_status(f, &APPLICANT_SEED, &session_id).await.1["payload"].clone()
}

/// A credential whose issuer is known by an X.509 chain, not a DID — an EUDI
/// PID provider's — is evidence when the chain ends at a configured trust
/// anchor and names the issuer; under an `any` criterion it is admitted.
#[tokio::test]
async fn an_x509_issuers_credential_is_trusted_through_its_anchor() {
    let (x5c, ca_pem) = x509_issuer_chain(0x81);
    let f = fixture_trusting(vec![oid4vp_test_identity("swiyu", 0x31)], Some(&ca_pem)).await;
    let status = present_once(&f, |aud, nonce| {
        presentation_by(VCT, aud, nonce, X509_ISSUER, Some(x5c.clone())).1
    })
    .await;
    assert_eq!(status["state"], "presented", "{status}");
    assert_eq!(
        status["evidence"]["credentials"][0]["issuer"], X509_ISSUER,
        "{status}"
    );
}

/// Without an anchor for it, or for an issuer its certificate does not name,
/// the same credential does not verify.
#[tokio::test]
async fn an_x509_issuer_without_an_anchor_or_its_name_is_refused() {
    let (x5c, ca_pem) = x509_issuer_chain(0x81);
    let (_, other_ca) = x509_issuer_chain(0x82);

    for (anchor, iss) in [
        (None, X509_ISSUER),
        (Some(other_ca.as_str()), X509_ISSUER),
        (Some(ca_pem.as_str()), "https://other.example.org"),
    ] {
        let f = fixture_trusting(vec![oid4vp_test_identity("swiyu", 0x31)], anchor).await;
        let status = present_once(&f, |aud, nonce| {
            presentation_by(VCT, aud, nonce, iss, Some(x5c.clone())).1
        })
        .await;
        assert_eq!(status["state"], "refused", "{iss}: {status}");
        assert_eq!(status["reason"], "presentationInvalid", "{iss}: {status}");
    }
}

/// The key identifier (base64url) of the CA that issued an `x5c` leaf.
fn authority_of(x5c: &[String]) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use x509_parser::prelude::*;
    let der = STANDARD.decode(&x5c[0]).unwrap();
    let (_, leaf) = X509Certificate::from_der(&der).unwrap();
    let id = leaf
        .extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => aki.key_identifier.clone(),
            _ => None,
        })
        .expect("the leaf names its CA");
    URL_SAFE_NO_PAD.encode(id.0)
}

/// A query's `trusted_authorities` is published to the wallet and held at the
/// response: a credential certified by another anchored CA verifies, and is
/// still refused, because no authority the query names certifies it.
#[tokio::test]
async fn trusted_authorities_admits_only_the_named_authoritys_issuers() {
    let (x5c, ca_pem) = x509_issuer_chain(0x81);
    let (other_x5c, other_pem) = x509_issuer_chain(0x82);
    let authorities = json!([{ "type": "aki", "values": [authority_of(&x5c)] }]);
    let builder = TestVtc::builder()
        .with_audit(true)
        .with_public_url(PUBLIC_URL)
        .with_oid4vp_identity(oid4vp_test_identity("swiyu", 0x31))
        .with_x509_trust_anchor_pem(&format!("{ca_pem}{other_pem}"));
    let f = fixture_built_with(builder, Some(authorities.clone())).await;

    // The wallet is told which authorities count.
    let (_, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
    let session_id = body["payload"]["sessionId"].as_str().unwrap();
    let (_, _, bytes) = get_request_object(&f, session_id).await;
    let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
    assert_eq!(
        request["dcql_query"]["credentials"][0]["trusted_authorities"], authorities,
        "{request}"
    );

    let status = present_once(&f, |aud, nonce| {
        presentation_by(VCT, aud, nonce, X509_ISSUER, Some(x5c.clone())).1
    })
    .await;
    assert_eq!(status["state"], "presented", "{status}");

    let status = present_once(&f, |aud, nonce| {
        presentation_by(VCT, aud, nonce, X509_ISSUER, Some(other_x5c.clone())).1
    })
    .await;
    assert_eq!(status["state"], "refused", "{status}");
    assert_eq!(status["reason"], "issuerNotTrusted", "{status}");
}

/// An EUDI identity whose access certificate is not installed yet opens no
/// session: there is no `client_id` to present.
#[tokio::test]
async fn an_eudi_identity_without_its_certificate_opens_no_session() {
    let mut eudi = oid4vp_test_eudi_identity("eudi", 0x61);
    eudi.x5c = None;
    let f = fixture_with(vec![eudi]).await;
    let (code, body) = start_session(
        &f,
        &APPLICANT_SEED,
        json!({ "criterion": f.digest, "clientIdPrefix": "x509_hash" }),
    )
    .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        tt_error_code(&body),
        jr::WALLET_SESSION_START_ERR_VERIFIER_NOT_CONFIGURED
    );
}

/// A wallet whose holder declines answers with an OpenID4VP error; that is
/// received, and the session ends `refused` with `walletDeclined`.
#[tokio::test]
async fn a_declining_wallet_ends_the_session_refused() {
    let f = fixture().await;
    let (_, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
    let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
    let (code, body) = post_response(
        &f,
        &session_id,
        "error=access_denied&error_description=declined".into(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
    assert_eq!(body["payload"]["state"], "refused");
    assert_eq!(body["payload"]["reason"], "walletDeclined");
    assert!(body["payload"].get("evidence").is_none());
}

/// A presentation bound to another nonce, or that does not answer the query,
/// is refused — and says which, to the applicant only.
#[tokio::test]
async fn a_presentation_that_does_not_verify_or_satisfy_is_refused() {
    let f = fixture().await;
    let client_id = format!("decentralized_identifier:{TEST_VERIFIER_DID}");

    for (vct, nonce_override, reason) in [
        (VCT, Some("another-nonce"), "presentationInvalid"),
        (
            "https://example.org/credentials/other",
            None,
            "queryNotSatisfied",
        ),
    ] {
        let (_, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
        let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
        let (_, _, bytes) = get_request_object(&f, &session_id).await;
        let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
        let nonce = nonce_override.unwrap_or(request["nonce"].as_str().unwrap());
        let (_, vp) = presentation(vct, &client_id, nonce);
        let form = encrypted_response(
            &request,
            &json!({ "vp_token": { "residence": [vp] }, "state": request["state"] }),
        );
        let (code, _) = post_response(&f, &session_id, form).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{reason}");
        let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
        assert_eq!(body["payload"]["state"], "refused", "{reason}");
        assert_eq!(body["payload"]["reason"], reason);
    }
}

/// An answer carries at most 32 credentials: with more, none is looked at.
#[tokio::test]
async fn an_answer_past_the_credential_limit_is_refused_unread() {
    let f = fixture().await;
    let client_id = format!("decentralized_identifier:{TEST_VERIFIER_DID}");
    for (times, reason) in [(32, "queryNotSatisfied"), (33, "presentationInvalid")] {
        let (_, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
        let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
        let (_, _, bytes) = get_request_object(&f, &session_id).await;
        let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
        let nonce = request["nonce"].as_str().unwrap();
        // Verifies, and is not what was asked for.
        let (_, vp) = presentation("https://example.org/credentials/other", &client_id, nonce);
        let form = encrypted_response(
            &request,
            &json!({ "vp_token": { "residence": vec![vp; times] }, "state": request["state"] }),
        );
        let (code, _) = post_response(&f, &session_id, form).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{times}");
        let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
        assert_eq!(body["payload"]["reason"], reason, "{times}");
    }
}

/// Every code `wallet-session/start/0.1` declares, in the circumstance it
/// names.
#[tokio::test]
async fn the_start_task_answers_with_the_codes_its_spec_declares() {
    let f = fixture().await;
    let refused = |body: &Value| tt_error_code(body).to_string();

    // criterionNotFound
    let (code, body) = start_session(
        &f,
        &APPLICANT_SEED,
        json!({ "criterion": "zQmaf3wtkysZWg8vCzdetBwzjiHACZz8JAxTVr4W66chiXV" }),
    )
    .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused(&body),
        jr::WALLET_SESSION_START_ERR_CRITERION_NOT_FOUND
    );

    // noWalletPresentation: a criterion asking for no credential.
    let stored = vtc_service::schemas::accepts::store_accepts(
        &f.vtc.state.schemas_ks,
        &AcceptsCriterion::new("by-review", Admission::Review, "did:key:zAdmin"),
    )
    .await
    .unwrap();
    let plain = vtc_service::join::ops::manifest::manifest_criterion(stored)
        .unwrap()
        .digest;
    let (_, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": plain })).await;
    assert_eq!(
        refused(&body),
        jr::WALLET_SESSION_START_ERR_NO_WALLET_PRESENTATION
    );

    // verifierNotConfigured: no identity for the prefix asked for.
    let (_, body) = start_session(
        &f,
        &APPLICANT_SEED,
        json!({ "criterion": f.digest, "clientIdPrefix": "x509_hash" }),
    )
    .await;
    assert_eq!(
        refused(&body),
        jr::WALLET_SESSION_START_ERR_VERIFIER_NOT_CONFIGURED
    );

    // requestNotFound: no such request, and somebody else's.
    let (_, body) = start_session(
        &f,
        &APPLICANT_SEED,
        json!({ "criterion": f.digest, "requestId": Uuid::new_v4().to_string() }),
    )
    .await;
    assert_eq!(
        refused(&body),
        jr::WALLET_SESSION_START_ERR_REQUEST_NOT_FOUND
    );
    let theirs = seed_request(&f, "did:key:zSomebodyElse", JoinStatus::Deferred).await;
    let (_, body) = start_session(
        &f,
        &APPLICANT_SEED,
        json!({ "criterion": f.digest, "requestId": theirs.to_string() }),
    )
    .await;
    assert_eq!(
        refused(&body),
        jr::WALLET_SESSION_START_ERR_REQUEST_NOT_FOUND
    );

    // requestClosed: the applicant's own, decided.
    let decided = seed_request(&f, &applicant_did(&APPLICANT_SEED), JoinStatus::Rejected).await;
    let (_, body) = start_session(
        &f,
        &APPLICANT_SEED,
        json!({ "criterion": f.digest, "requestId": decided.to_string() }),
    )
    .await;
    assert_eq!(refused(&body), jr::WALLET_SESSION_START_ERR_REQUEST_CLOSED);

    // A deferred request of their own takes evidence, and status names it.
    let deferred = seed_request(&f, &applicant_did(&APPLICANT_SEED), JoinStatus::Deferred).await;
    let (code, body) = start_session(
        &f,
        &APPLICANT_SEED,
        json!({ "criterion": f.digest, "requestId": deferred.to_string() }),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
    let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
    assert_eq!(body["payload"]["requestId"], deferred.to_string());
}

/// `tooManySessions`: the default bound is three open sessions per applicant.
/// (Its own fixture: the unauthenticated budget is ten documents a burst.)
#[tokio::test]
async fn the_start_task_bounds_an_applicants_open_sessions() {
    let f = fixture().await;
    for _ in 0..3 {
        let (code, body) =
            start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
        assert_eq!(code, StatusCode::OK, "{body}");
    }
    let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        tt_error_code(&body),
        jr::WALLET_SESSION_START_ERR_TOO_MANY_SESSIONS
    );
    // Another applicant is not counted against.
    let (code, _) = start_session(&f, &[0x43; 32], json!({ "criterion": f.digest })).await;
    assert_eq!(code, StatusCode::OK);
}

/// A community with no verifier identity installed refuses every session.
#[tokio::test]
async fn a_community_with_no_verifier_identity_opens_no_session() {
    let f = fixture_with(Vec::new()).await;
    let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": f.digest })).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        tt_error_code(&body),
        jr::WALLET_SESSION_START_ERR_VERIFIER_NOT_CONFIGURED
    );
}

/// The wallet endpoints name no session for an id that is not one.
#[tokio::test]
async fn the_wallet_endpoints_refuse_an_unknown_session() {
    let f = fixture().await;
    let (code, _, _) = get_request_object(&f, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let (code, body) =
        post_response(&f, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "response=x".into()).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");
}

async fn seed_request(f: &Fixture, applicant: &str, status: JoinStatus) -> Uuid {
    let mut request =
        vtc_service::join::JoinRequest::new(applicant.to_string(), json!({"vp": "x"}));
    request.status = status;
    vtc_service::join::storage::store_join_request(&f.vtc.state.join_requests_ks, &request)
        .await
        .unwrap();
    request.id
}

// ── wallet evidence on the join ──

const SUBMIT: &str = "https://trusttasks.org/spec/vtc/join-requests/submit/0.3";

/// Open a session (with `extra` start members), and have a wallet answer it
/// with a residence permit. Returns the session id.
async fn present_into(f: &Fixture, seed: &[u8; 32], extra: Value) -> String {
    let mut payload = json!({ "criterion": f.digest });
    if let (Some(p), Some(e)) = (payload.as_object_mut(), extra.as_object()) {
        p.extend(e.clone());
    }
    let (code, body) = start_session(f, seed, payload).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
    let (_, _, bytes) = get_request_object(f, &session_id).await;
    let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
    let client_id = format!("decentralized_identifier:{TEST_VERIFIER_DID}");
    let (_, vp) = presentation(VCT, &client_id, request["nonce"].as_str().unwrap());
    let form = encrypted_response(
        &request,
        &json!({ "vp_token": { "residence": [vp] }, "state": request["state"] }),
    );
    let (code, body) = post_response(f, &session_id, form).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    session_id
}

async fn submit(f: &Fixture, seed: &[u8; 32], criterion: &str) -> (StatusCode, Value) {
    let doc = signed(
        seed,
        SUBMIT,
        json!({
            "vp": { "type": "VerifiablePresentation" },
            "registryConsent": false,
            "criterion": criterion,
        }),
    )
    .await;
    post_tt(f, doc).await
}

/// Evidence collected without a request is held for the applicant's next
/// submission under that criterion, which it then meets; the session is bound
/// to the request that took it.
#[tokio::test]
async fn held_wallet_evidence_meets_the_criterion_at_the_next_submission() {
    let f = fixture().await;
    let session_id = present_into(&f, &APPLICANT_SEED, json!({})).await;

    let (code, body) = submit(&f, &APPLICANT_SEED, &f.digest).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    // A `review` criterion that is met is referred to the community.
    assert_eq!(body["payload"]["verdict"]["effect"], "refer", "{body}");
    let request_id = body["payload"]["requestId"].as_str().unwrap().to_string();

    let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
    assert_eq!(body["payload"]["requestId"], request_id);
    assert!(
        body["payload"]["evidence"].get("heldUntil").is_none(),
        "{body}"
    );
    let recorded = vtc_service::join::storage::get_wallet_evidence(
        &f.vtc.state.join_requests_ks,
        request_id.parse().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(recorded.items.len(), 1);
    assert_eq!(recorded.items[0].session_id, session_id);

    // Without the wallet, the same submission does not meet it.
    let (code, body) = submit(&f, &[0x44; 32], &f.digest).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_ne!(body["payload"]["verdict"]["effect"], "refer", "{body}");
}

/// Seed a request of the applicant's, recorded as decided under the
/// `residence` criterion and still lacking its credential.
async fn seed_lacking(f: &Fixture, status: JoinStatus) -> Uuid {
    let mut request = vtc_service::join::JoinRequest::new(
        applicant_did(&APPLICANT_SEED),
        json!({ "type": "VerifiablePresentation" }),
    );
    request.status = status;
    vtc_service::join::storage::store_join_request(&f.vtc.state.join_requests_ks, &request)
        .await
        .unwrap();
    vtc_service::join::storage::store_criterion(
        &f.vtc.state.join_requests_ks,
        request.id,
        &vtc_service::join::criteria::CriterionFact {
            id: "residence".into(),
            requirements_digest: f.digest.clone(),
            admission: Admission::Review,
            met: false,
            needs: vec!["credentials".into()],
            cited: true,
            superseded: false,
        },
        SystemTime::now(),
    )
    .await
    .unwrap();
    request.id
}

async fn request_status(f: &Fixture, id: Uuid) -> JoinStatus {
    vtc_service::join::storage::get_join_request(&f.vtc.state.join_requests_ks, id)
        .await
        .unwrap()
        .unwrap()
        .status
}

async fn recorded_criterion(f: &Fixture, id: Uuid) -> vtc_service::join::criteria::CriterionFact {
    vtc_service::join::storage::get_criterion(&f.vtc.state.join_requests_ks, id)
        .await
        .unwrap()
        .unwrap()
        .criterion
}

async fn recorded_wallet_items(f: &Fixture, id: Uuid) -> usize {
    vtc_service::join::storage::get_wallet_evidence(&f.vtc.state.join_requests_ks, id)
        .await
        .unwrap()
        .items
        .len()
}

/// A deferred request is decided again when the wallet answers a session bound
/// to it: the credential it lacked now meets the criterion, so it is referred.
#[tokio::test]
async fn a_deferred_request_is_decided_again_on_wallet_evidence() {
    let f = fixture().await;
    let id = seed_lacking(&f, JoinStatus::Deferred).await;
    present_into(&f, &APPLICANT_SEED, json!({ "requestId": id.to_string() })).await;
    assert_eq!(request_status(&f, id).await, JoinStatus::Pending);
    assert_eq!(recorded_wallet_items(&f, id).await, 1);
    assert!(recorded_criterion(&f, id).await.met);
}

/// A pending request is under review: the evidence is recorded for the
/// reviewer, and nothing is decided underneath them.
#[tokio::test]
async fn wallet_evidence_on_a_pending_request_is_recorded_not_decided() {
    let f = fixture().await;
    let id = seed_lacking(&f, JoinStatus::Pending).await;
    present_into(&f, &APPLICANT_SEED, json!({ "requestId": id.to_string() })).await;
    assert_eq!(request_status(&f, id).await, JoinStatus::Pending);
    assert_eq!(recorded_wallet_items(&f, id).await, 1);
    assert!(!recorded_criterion(&f, id).await.met, "not re-decided");
}

/// A Data Integrity presentation answers a wallet session (#2868's finding): the
/// response's `vp_token` is already the DCQL map, so each of its presentations is
/// verified as one presentation — handing a bare Data Integrity VP to the map
/// reader verified its fields as presentations and refused every one. The
/// criterion offers either an SD-JWT VC (what opens a session) or an `ldp_vc`,
/// and the wallet answers with the second.
#[tokio::test]
async fn a_data_integrity_presentation_answers_a_wallet_session() {
    use vti_rooms_dtg::test_support::Party;
    let f = fixture().await;
    let mut criterion = AcceptsCriterion::new("membership", Admission::Review, "did:key:zAdmin");
    criterion.query = Some(json!({
        "credentials": [{
            "id": "residence",
            "format": "dc+sd-jwt",
            "meta": { "vct_values": [VCT] },
            "claims": [{ "path": ["givenName"] }]
        }, {
            "id": "membership",
            "format": "ldp_vc",
            "meta": { "type_values": ["MembershipCredential"] },
            "claims": [{ "path": ["givenName"] }]
        }],
        "credential_sets": [{ "options": [["residence"], ["membership"]] }]
    }));
    criterion.credential_issuers = Some(CredentialIssuers::Any);
    let stored = vtc_service::schemas::accepts::store_accepts(&f.vtc.state.schemas_ks, &criterion)
        .await
        .expect("store the criterion");
    let digest = vtc_service::join::ops::manifest::manifest_criterion(stored)
        .expect("served criterion")
        .digest;

    let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": digest })).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
    let (code, _, bytes) = get_request_object(&f, &session_id).await;
    assert_eq!(code, StatusCode::OK);
    let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);

    // A credential from an Ed25519 `did:key` issuer, about the holder.
    let (issuer, holder) = (Party::new(), Party::new());
    let now = SystemTime::now();
    let mut vc = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "type": ["VerifiableCredential", "MembershipCredential"],
        "issuer": issuer.did,
        "validFrom": clock::rfc3339_offset(now - clock::minutes(1)),
        "validUntil": clock::rfc3339_offset(now + clock::days(30)),
        "credentialSubject": { "id": holder.did, "givenName": "Alice" },
    });
    let proof = DataIntegrityProof::sign(
        &vc,
        &issuer.secret,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .unwrap();
    vc["proof"] = serde_json::to_value(proof).unwrap();
    // The holder's presentation, bound to the request's nonce and client identifier.
    let mut vp = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiablePresentation"],
        "holder": holder.did,
        "verifiableCredential": [vc],
    });
    let proof = DataIntegrityProof::sign(
        &vp,
        &holder.secret,
        SignOptions::new()
            .with_proof_purpose("authentication")
            .with_challenge(request["nonce"].as_str().unwrap())
            .with_domain(request["client_id"].as_str().unwrap().to_string()),
    )
    .await
    .unwrap();
    vp["proof"] = serde_json::to_value(proof).unwrap();

    let form = encrypted_response(
        &request,
        &json!({ "vp_token": { "membership": [vp] }, "state": request["state"] }),
    );
    let (code, body) = post_response(&f, &session_id, form).await;
    assert_eq!(code, StatusCode::OK, "{body}");

    let (code, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let read: status::Response = serde_json::from_value(body["payload"].clone()).unwrap();
    assert_eq!(read.state, status::ResponseState::Presented, "{body}");
    let evidence = read.evidence.expect("evidence when presented");
    assert!(evidence.satisfied);
    assert_eq!(evidence.holder.as_str(), holder.did);
    assert_eq!(evidence.credentials.len(), 1);
    assert_eq!(evidence.credentials[0].format.as_str(), "ldp_vc");
}

/// A witness credential counts toward a join criterion only on the host's full
/// verdict (a trusted witness, a completed session, an edge held here), and a
/// wallet session carries nothing that could give it one. So one meets no
/// criterion, however its claims are laid out, while another statement does.
#[tokio::test]
async fn a_witness_credential_from_a_wallet_meets_no_criterion() {
    const STATEMENT: &str = "StatementCredential";
    let witnessed = dtg_credentials::WITNESSED_V1;
    let endorses = dtg_credentials::ENDORSES_V1;
    // (what the criterion reads the predicate from, what the credential
    // states, whether it may count)
    let cases = [
        (
            json!(["predicate"]),
            json!({ "predicate": witnessed }),
            false,
        ),
        (
            json!(["predicate"]),
            json!({ "predicate": witnessed, "type": "Other" }),
            false,
        ),
        (
            json!(["predicate"]),
            json!({ "predicate": witnessed, "credentialSubject": { "id": "did:example:x" } }),
            false,
        ),
        (
            json!(["credentialSubject", "predicate"]),
            json!({ "credentialSubject": { "predicate": witnessed } }),
            false,
        ),
        (
            json!(["vc", "credentialSubject", "predicate"]),
            json!({ "vc": { "credentialSubject": { "predicate": witnessed } } }),
            false,
        ),
        (
            json!(["predicate", null]),
            json!({ "predicate": [witnessed] }),
            false,
        ),
        (
            json!(["object", "kind"]),
            json!({ "~predicate": witnessed, "object": { "kind": "proximity" } }),
            false,
        ),
        (json!(["predicate"]), json!({ "predicate": endorses }), true),
    ];
    let mut wrong = Vec::new();
    for (path, stated, counts) in cases {
        let f = admitting_fixture().await;
        let mut criterion =
            AcceptsCriterion::new("statement", Admission::Automatic, "did:key:zAdmin");
        criterion.query = Some(json!({
            "credentials": [{
                "id": "statement",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [STATEMENT] },
                "claims": [{ "path": path }]
            }]
        }));
        criterion.credential_issuers = Some(CredentialIssuers::Any);
        let stored =
            vtc_service::schemas::accepts::store_accepts(&f.vtc.state.schemas_ks, &criterion)
                .await
                .unwrap();
        let digest = vtc_service::join::ops::manifest::manifest_criterion(stored)
            .unwrap()
            .digest;

        let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": digest })).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
        let (_, _, bytes) = get_request_object(&f, &session_id).await;
        let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
        let (_, _, self_issued) = p256(0x51);
        let (_, vp) = presentation_claiming(
            STATEMENT,
            request["client_id"].as_str().unwrap(),
            request["nonce"].as_str().unwrap(),
            &self_issued,
            None,
            &stated,
        );
        let form = encrypted_response(
            &request,
            &json!({ "vp_token": { "statement": [vp] }, "state": request["state"] }),
        );
        let (_, _) = post_response(&f, &session_id, form).await;
        let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
        let presented = body["payload"]["state"] == "presented";

        let (code, body) = submit(&f, &APPLICANT_SEED, &digest).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let admitted = body["payload"]["verdict"]["effect"] == "allow";
        if (presented, admitted) != (counts, counts) {
            wrong.push(format!(
                "{stated}: presented {presented}, admitted {admitted}, expected {counts}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A Data Integrity credential answers a wallet session only when the key that
/// presents it is its subject, as an SD-JWT VC's key-binding JWT must be signed
/// by its confirmation key (`wallet-session/start/0.1` consumer rule 9) — also
/// where the query itself asks for no holder binding.
#[tokio::test]
async fn a_wallets_credential_counts_only_for_its_subject() {
    use crate::common::signed::data_integrity_vp;
    use vti_rooms_dtg::test_support::Party;
    const CREDENTIAL: &str = "MembershipCredential";
    let (issuer, holder, other) = (Party::new(), Party::new(), Party::new());
    let mut wrong = Vec::new();
    for (subject, binding, counts) in [
        (
            json!({ "id": holder.did, "givenName": "Alice" }),
            true,
            true,
        ),
        (
            json!({ "id": other.did, "givenName": "Alice" }),
            true,
            false,
        ),
        (
            json!({ "id": other.did, "givenName": "Alice" }),
            false,
            false,
        ),
        (json!({ "givenName": "Alice" }), true, false),
        // The query's path is the subject's own claim, not one inside it.
        (
            json!({ "id": holder.did, "credentialSubject": { "givenName": "Alice" } }),
            true,
            false,
        ),
    ] {
        let f = admitting_fixture().await;
        let mut criterion =
            AcceptsCriterion::new("employee", Admission::Automatic, "did:key:zAdmin");
        criterion.query = Some(json!({
            "credentials": [{
                "id": "residence",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [VCT] },
            }, {
                "id": "employee",
                "format": "ldp_vc",
                "meta": { "type_values": [CREDENTIAL] },
                "claims": [{ "path": ["credentialSubject", "givenName"] }],
                "require_cryptographic_holder_binding": binding,
            }],
            "credential_sets": [{ "options": [["residence"], ["employee"]] }]
        }));
        criterion.credential_issuers = Some(CredentialIssuers::Any);
        let stored =
            vtc_service::schemas::accepts::store_accepts(&f.vtc.state.schemas_ks, &criterion)
                .await
                .unwrap();
        let digest = vtc_service::join::ops::manifest::manifest_criterion(stored)
            .unwrap()
            .digest;

        let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": digest })).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
        let (_, _, bytes) = get_request_object(&f, &session_id).await;
        let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);

        let vp = data_integrity_vp(
            &issuer,
            &holder,
            CREDENTIAL,
            &subject,
            request["nonce"].as_str().unwrap(),
            request["client_id"].as_str().unwrap(),
        )
        .await;
        let form = encrypted_response(
            &request,
            &json!({ "vp_token": { "employee": [vp] }, "state": request["state"] }),
        );
        let (_, _) = post_response(&f, &session_id, form).await;
        let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
        let presented = body["payload"]["state"] == "presented";

        let (code, body) = submit(&f, &APPLICANT_SEED, &digest).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let admitted = body["payload"]["verdict"]["effect"] == "allow";
        if (presented, admitted) != (counts, counts) {
            wrong.push(format!(
                "{subject}, binding asked {binding}: presented {presented}, admitted {admitted}, \
                 expected {counts}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A basic bbs-2023 proof shows possession and no holder key, so it answers no
/// wallet session (`wallet-session/start/0.1` consumer rule 9), whether or not
/// the query asks for holder binding, as it counts for nothing on
/// `credential-exchange/present`.
#[cfg(feature = "bbs")]
#[tokio::test]
async fn a_basic_bbs_proof_answers_no_wallet_session() {
    use affinidi_data_integrity::bbs_2023_transform::{create_derived_proof, sign_base_document};
    let sk = affinidi_bbs::keygen(b"vtc-bbs-verify-key-material-32by", b"").unwrap();
    let pk = affinidi_bbs::sk_to_pk(&sk);
    let issuer = affinidi_crypto::bls12381::g2_pub_to_did_key(&pk.to_bytes());
    let base = sign_base_document(
        &json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://www.w3.org/ns/credentials/examples/v2"
            ],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": issuer,
            "validFrom": "2020-01-01T00:00:00Z",
            "validUntil": "2100-01-01T00:00:00Z",
            "credentialSubject": { "id": "did:key:zSubject", "memberLevel": "gold" }
        }),
        &["/@context", "/type", "/issuer", "/credentialSubject/id"],
        &format!("{issuer}#{}", issuer.trim_start_matches("did:key:")),
        "2020-01-01T00:00:00Z",
        &sk,
        &pk,
        b"vtc-bbs-test-hmac-key-32-bytes!!",
    )
    .unwrap();
    for binding in [true, false] {
        let f = admitting_fixture().await;
        let mut criterion = AcceptsCriterion::new("bbs", Admission::Automatic, "did:key:zAdmin");
        criterion.query = Some(json!({
            "credentials": [{
                "id": "residence",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [VCT] },
            }, {
                "id": "membership",
                "format": "ldp_vc",
                "meta": { "type_values": ["MembershipCredential"] },
                "require_cryptographic_holder_binding": binding,
            }],
            "credential_sets": [{ "options": [["residence"], ["membership"]] }]
        }));
        criterion.credential_issuers = Some(CredentialIssuers::Any);
        let stored =
            vtc_service::schemas::accepts::store_accepts(&f.vtc.state.schemas_ks, &criterion)
                .await
                .unwrap();
        let digest = vtc_service::join::ops::manifest::manifest_criterion(stored)
            .unwrap()
            .digest;
        let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": digest })).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
        let (_, _, bytes) = get_request_object(&f, &session_id).await;
        let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
        let derived = create_derived_proof(
            &base,
            &["/credentialSubject/memberLevel"],
            request["nonce"].as_str().unwrap().as_bytes(),
            &pk,
        )
        .unwrap();
        let form = encrypted_response(
            &request,
            &json!({ "vp_token": { "membership": [derived] }, "state": request["state"] }),
        );
        let (_, _) = post_response(&f, &session_id, form).await;
        let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
        assert_eq!(
            body["payload"]["state"], "refused",
            "binding asked {binding}: {body}"
        );
    }
}

/// A predicate this community has registered only where a test says so.
const OWN_PREDICATE: &str = "https://community.example/predicates/resident/1";

async fn register_predicate(f: &Fixture, iri: &str) {
    vtc_service::endorsement_types::storage::store_type(
        &f.vtc.state.endorsement_types_ks,
        &vtc_service::endorsement_types::EndorsementType {
            type_uri: iri.to_string(),
            claim_schema: None,
            description: None,
            created_at: std::time::SystemTime::now(),
            created_by_did: "did:key:zAdmin".into(),
        },
    )
    .await
    .unwrap();
}

async fn unregister_predicate(f: &Fixture, iri: &str) {
    vtc_service::endorsement_types::storage::delete_type(&f.vtc.state.endorsement_types_ks, iri)
        .await
        .unwrap();
}

/// Publish a criterion for a credential of type `vct` stating a predicate, and
/// have `seed`'s wallet answer it with `stated`. Returns the criterion's digest
/// and what the session's status then says.
async fn present_statement(
    f: &Fixture,
    seed: &[u8; 32],
    vct: &str,
    path: Value,
    stated: &Value,
) -> (String, Value) {
    let mut criterion = AcceptsCriterion::new("statement", Admission::Automatic, "did:key:zAdmin");
    criterion.query = Some(json!({
        "credentials": [{
            "id": "statement",
            "format": "dc+sd-jwt",
            "meta": { "vct_values": [vct] },
            "claims": [{ "path": path }]
        }]
    }));
    criterion.credential_issuers = Some(CredentialIssuers::Any);
    let stored = vtc_service::schemas::accepts::store_accepts(&f.vtc.state.schemas_ks, &criterion)
        .await
        .unwrap();
    let digest = vtc_service::join::ops::manifest::manifest_criterion(stored)
        .unwrap()
        .digest;
    let (code, body) = start_session(f, seed, json!({ "criterion": digest })).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
    let (_, _, bytes) = get_request_object(f, &session_id).await;
    let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);
    let (_, _, self_issued) = p256(0x51);
    let (_, vp) = presentation_claiming(
        vct,
        request["client_id"].as_str().unwrap(),
        request["nonce"].as_str().unwrap(),
        &self_issued,
        None,
        stated,
    );
    let form = encrypted_response(
        &request,
        &json!({ "vp_token": { "statement": [vp] }, "state": request["state"] }),
    );
    let (_, _) = post_response(f, &session_id, form).await;
    let (_, body) = session_status(f, seed, &session_id).await;
    (digest, body["payload"].clone())
}

/// A statement in a wallet's answer counts only under a predicate the community
/// has registered, as on `credential-exchange/present`. So does a credential of
/// another type that shows a predicate.
#[tokio::test]
async fn a_wallets_statement_counts_only_under_a_registered_predicate() {
    const STATEMENT: &str = "StatementCredential";
    let own = json!({ "predicate": OWN_PREDICATE });
    let nested = json!({ "credentialSubject": { "predicate": OWN_PREDICATE } });
    let nested_path = json!(["credentialSubject", "predicate"]);
    let mut wrong = Vec::new();
    for (vct, path, stated, registered, counts) in [
        (STATEMENT, json!(["predicate"]), &own, false, false),
        (STATEMENT, json!(["predicate"]), &own, true, true),
        (STATEMENT, nested_path.clone(), &nested, false, false),
        (STATEMENT, nested_path, &nested, true, true),
        (VCT, json!(["predicate"]), &own, false, false),
        (VCT, json!(["predicate"]), &own, true, true),
    ] {
        let f = admitting_fixture().await;
        if registered {
            register_predicate(&f, OWN_PREDICATE).await;
        }
        let (digest, status) = present_statement(&f, &APPLICANT_SEED, vct, path, stated).await;
        if !counts {
            assert_eq!(status["reason"], "queryNotSatisfied", "{status}");
        }
        let (code, body) = submit(&f, &APPLICANT_SEED, &digest).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let presented = status["state"] == "presented";
        let admitted = body["payload"]["verdict"]["effect"] == "allow";
        if (presented, admitted) != (counts, counts) {
            wrong.push(format!(
                "{vct} {stated}, registered {registered}: presented {presented}, admitted \
                 {admitted}, expected {counts}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Evidence recorded while a predicate was registered is read by the list as it
/// is when the join is decided. Whoever was admitted on it stays a member.
#[tokio::test]
async fn recorded_statements_are_read_by_the_predicates_registered_now() {
    const STATEMENT: &str = "StatementCredential";
    const LATER_SEED: [u8; 32] = [0x6B; 32];
    let f = admitting_fixture().await;
    register_predicate(&f, OWN_PREDICATE).await;
    let stated = json!({ "predicate": OWN_PREDICATE });
    let path = json!(["predicate"]);
    let (digest, status) =
        present_statement(&f, &APPLICANT_SEED, STATEMENT, path.clone(), &stated).await;
    assert_eq!(status["state"], "presented", "{status}");
    let (_, body) = submit(&f, &APPLICANT_SEED, &digest).await;
    assert_eq!(body["payload"]["verdict"]["effect"], "allow", "{body}");
    let member = applicant_did(&APPLICANT_SEED);
    let before = vtc_service::members::get_member(&f.vtc.state.members_ks, &member)
        .await
        .unwrap()
        .expect("admitted");

    let (digest, status) = present_statement(&f, &LATER_SEED, STATEMENT, path, &stated).await;
    assert_eq!(status["state"], "presented", "{status}");
    unregister_predicate(&f, OWN_PREDICATE).await;
    let (code, body) = submit(&f, &LATER_SEED, &digest).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_ne!(body["payload"]["verdict"]["effect"], "allow", "{body}");

    // The request keeps the evidence, and each new decision reads it again.
    let request: Uuid = body["payload"]["requestId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(recorded_wallet_items(&f, request).await, 1);
    for (registered, status) in [(false, JoinStatus::Deferred), (true, JoinStatus::Approved)] {
        if registered {
            register_predicate(&f, OWN_PREDICATE).await;
        }
        vtc_service::join::supplement_inner(
            &f.vtc.state,
            &applicant_did(&LATER_SEED),
            Some(request),
            json!({ "type": "VerifiablePresentation" }),
            json!({}),
            vtc_service::join::JoinTransport::Rest,
        )
        .await
        .expect("a deferred request accepts a supplement");
        assert_eq!(request_status(&f, request).await, status);
    }

    let after = vtc_service::members::get_member(&f.vtc.state.members_ks, &member)
        .await
        .unwrap()
        .expect("still a member");
    assert_eq!(
        serde_json::to_value(&after).unwrap(),
        serde_json::to_value(&before).unwrap()
    );
}

/// Evidence held for the next submission is read by the rules a session is
/// answered under now, also when it was recorded under others.
#[tokio::test]
async fn held_evidence_is_read_by_the_rules_of_today() {
    use crate::common::signed::data_integrity_vp;
    use vti_rooms_dtg::test_support::Party;
    const CREDENTIAL: &str = "MembershipCredential";
    let (issuer, holder) = (Party::new(), Party::new());
    let subject = json!({ "id": holder.did, "givenName": "Alice" });
    let mut wrong = Vec::new();
    for (recorded, counts) in [
        (subject.clone(), true),
        (
            json!({ "id": "did:key:zOther", "givenName": "Alice" }),
            false,
        ),
        (
            json!({
                "id": holder.did,
                "givenName": "Alice",
                "predicate": dtg_credentials::WITNESSED_V1
            }),
            false,
        ),
    ] {
        let f = admitting_fixture().await;
        let mut criterion =
            AcceptsCriterion::new("employee", Admission::Automatic, "did:key:zAdmin");
        criterion.query = Some(json!({
            "credentials": [{
                "id": "residence",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [VCT] },
            }, {
                "id": "employee",
                "format": "ldp_vc",
                "meta": { "type_values": [CREDENTIAL] },
                "claims": [{ "path": ["credentialSubject", "givenName"] }],
                            }],
            "credential_sets": [{ "options": [["residence"], ["employee"]] }]
        }));
        criterion.credential_issuers = Some(CredentialIssuers::Any);
        let stored =
            vtc_service::schemas::accepts::store_accepts(&f.vtc.state.schemas_ks, &criterion)
                .await
                .unwrap();
        let digest = vtc_service::join::ops::manifest::manifest_criterion(stored)
            .unwrap()
            .digest;

        let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": digest })).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
        let (_, _, bytes) = get_request_object(&f, &session_id).await;
        let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);

        let vp = data_integrity_vp(
            &issuer,
            &holder,
            CREDENTIAL,
            &subject,
            request["nonce"].as_str().unwrap(),
            request["client_id"].as_str().unwrap(),
        )
        .await;
        let form = encrypted_response(
            &request,
            &json!({ "vp_token": { "employee": [vp] }, "state": request["state"] }),
        );
        let (_, _) = post_response(&f, &session_id, form).await;
        let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
        assert_eq!(body["payload"]["state"], "presented", "{body}");

        let ks = &f.vtc.state.oid4vp_sessions_ks;
        let mut session = vtc_service::oid4vp::session::get(ks, &session_id)
            .await
            .unwrap()
            .unwrap();
        session.evidence.as_mut().unwrap().credentials[0].claims = recorded.clone();
        vtc_service::oid4vp::session::insert(ks, &session)
            .await
            .unwrap();

        let (code, body) = submit(&f, &APPLICANT_SEED, &digest).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let admitted = body["payload"]["verdict"]["effect"] == "allow";
        if admitted != counts {
            wrong.push(format!(
                "{recorded}: admitted {admitted}, expected {counts}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Evidence recorded before a W3C credential had to be bound to the key that
/// presented it may be a basic bbs-2023 proof, so none of it counts.
#[cfg(feature = "bbs")]
#[tokio::test]
async fn w3c_evidence_recorded_before_it_had_to_be_bound_does_not_count() {
    use crate::common::signed::data_integrity_vp;
    use vti_rooms_dtg::test_support::Party;
    const CREDENTIAL: &str = "MembershipCredential";
    let (issuer, holder) = (Party::new(), Party::new());
    let subject = json!({ "id": holder.did, "givenName": "Alice" });
    for (offset, counts) in [(-3600i64, true), (3600, false)] {
        let f = admitting_fixture().await;
        let mut criterion =
            AcceptsCriterion::new("employee", Admission::Automatic, "did:key:zAdmin");
        criterion.query = Some(json!({
            "credentials": [{
                "id": "residence",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [VCT] },
            }, {
                "id": "employee",
                "format": "ldp_vc",
                "meta": { "type_values": [CREDENTIAL] },
                "claims": [{ "path": ["credentialSubject", "givenName"] }],
                            }],
            "credential_sets": [{ "options": [["residence"], ["employee"]] }]
        }));
        criterion.credential_issuers = Some(CredentialIssuers::Any);
        let stored =
            vtc_service::schemas::accepts::store_accepts(&f.vtc.state.schemas_ks, &criterion)
                .await
                .unwrap();
        let digest = vtc_service::join::ops::manifest::manifest_criterion(stored)
            .unwrap()
            .digest;

        let (code, body) = start_session(&f, &APPLICANT_SEED, json!({ "criterion": digest })).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let session_id = body["payload"]["sessionId"].as_str().unwrap().to_string();
        let (_, _, bytes) = get_request_object(&f, &session_id).await;
        let request = decode_segment(&String::from_utf8(bytes).unwrap(), 1);

        let vp = data_integrity_vp(
            &issuer,
            &holder,
            CREDENTIAL,
            &subject,
            request["nonce"].as_str().unwrap(),
            request["client_id"].as_str().unwrap(),
        )
        .await;
        let form = encrypted_response(
            &request,
            &json!({ "vp_token": { "employee": [vp] }, "state": request["state"] }),
        );
        let (_, _) = post_response(&f, &session_id, form).await;
        let (_, body) = session_status(&f, &APPLICANT_SEED, &session_id).await;
        assert_eq!(body["payload"]["state"], "presented", "{body}");

        let since = vti_common::auth::session::now_epoch() as i64 + offset;
        f.vtc
            .state
            .oid4vp_sessions_ks
            .insert("meta:evidence-bound-since", &since)
            .await
            .unwrap();
        let (code, body) = submit(&f, &APPLICANT_SEED, &digest).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let admitted = body["payload"]["verdict"]["effect"] == "allow";
        assert_eq!(admitted, counts, "{offset}: {body}");
    }
}
