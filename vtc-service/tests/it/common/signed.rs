//! The signed-document door, as an administrator's client uses it: a Trust
//! Task built with the SDK's own builder, signed by a `did:key` party, and
//! posted to `POST /v1/trust-tasks`.
//!
//! The admin verbs have no REST route, so the integration suites that used to
//! drive their bearer routes drive this instead. The reply is the whole
//! document — a `#response`, or a `trust-task-error` — with its HTTP status.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::{VtcAclEntry, VtcRole, store_acl_entry};
use vtc_service::test_support::{TEST_VTC_DID, TestVtc};

/// A signer holding an ACL row of `role`, scoped to `contexts` (empty for an
/// unrestricted one).
pub async fn party_with_role(vtc: &TestVtc, role: VtcRole, contexts: &[&str]) -> Party {
    let party = Party::new();
    seed_role(vtc, &party.did, role, contexts).await;
    party
}

/// An unrestricted administrator.
pub async fn admin(vtc: &TestVtc) -> Party {
    party_with_role(vtc, VtcRole::Admin, &[]).await
}

/// Write `did`'s ACL row.
pub async fn seed_role(vtc: &TestVtc, did: &str, role: VtcRole, contexts: &[&str]) {
    store_acl_entry(
        &vtc.state.acl_ks,
        &VtcAclEntry {
            did: did.into(),
            admin: vtc_service::acl::legacy_seed_authority(&role, contexts),
            delegated_by: None,
            role,
            label: None,
            created_at: 0,
            created_by: "did:key:vtc-install".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        },
    )
    .await
    .expect("seed ACL row");
}

/// The unsigned document `from` would send.
pub fn unsigned(from: &Party, type_uri: &str, payload: Value) -> Value {
    let doc = vta_sdk::trust_task_sign::build_unsigned(type_uri, payload, &from.did, TEST_VTC_DID)
        .expect("build the document");
    serde_json::to_value(doc).expect("a document serialises")
}

/// `from`'s signing key. A did:key names its own verification method; any
/// other DID signs with the one its secret is identified by.
fn holder_key(from: &Party) -> vta_sdk::trust_task_sign::HolderKey {
    if from.did.starts_with("did:key:") {
        vta_sdk::trust_task_sign::HolderKey::from_did_key(&from.did, &from.secret_multibase)
            .expect("a did:key names its own verification method")
    } else {
        vta_sdk::trust_task_sign::HolderKey::new(from.secret.id.clone(), &from.secret_multibase)
            .expect("the secret names a verification method")
    }
}

/// The document `from` would send, signed by its key.
pub async fn signed(from: &Party, type_uri: &str, payload: Value) -> Value {
    let mut doc =
        vta_sdk::trust_task_sign::build_unsigned(type_uri, payload, &from.did, TEST_VTC_DID)
            .expect("build the document");
    let key = holder_key(from);
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .expect("sign the document");
    serde_json::to_value(doc).expect("a document serialises")
}

/// The document `from` would send to `recipient`, signed by its key.
pub async fn signed_to(from: &Party, recipient: &str, type_uri: &str, payload: Value) -> Value {
    let mut doc = vta_sdk::trust_task_sign::build_unsigned(type_uri, payload, &from.did, recipient)
        .expect("build the document");
    let key = holder_key(from);
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .expect("sign the document");
    serde_json::to_value(doc).expect("a document serialises")
}

/// Post `doc` to `POST /v1/trust-tasks`.
///
/// Each call comes from an address of its own. The document endpoint sits
/// behind the per-address governor (a burst of ten), and these suites send
/// many more documents than that on purpose; what they test is the verb, not
/// the governor, which `rate_limit_source.rs` covers.
pub async fn post(vtc: &TestVtc, doc: &Value) -> (StatusCode, Value) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let peer = std::net::SocketAddr::from(([10, (n >> 16) as u8, (n >> 8) as u8, n as u8], 40_000));
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/trust-tasks")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(doc).unwrap()))
        .unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    // As a task of its own, so that the service runs on the stack its runtime gives a task and not
    // below the test's own frames, which can be large. Dropping this future does not stop the
    // request.
    let answer = tokio::spawn(vtc.router.clone().oneshot(req));
    let res = answer.await.expect("the service answers").unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// As [`post`], also returning the `Set-Cookie` values the reply carries — for
/// the tasks that set the console's cookie session on the HTTPS door
/// (`vtc/auth/admin-session/0.2`).
pub async fn post_for_cookies(vtc: &TestVtc, doc: &Value) -> (StatusCode, Vec<String>, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/trust-tasks")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(doc).unwrap()))
        .unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [10, 255, 0, 1],
            40_000,
        ))));
    let res = vtc.router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let cookies = res
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        cookies,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Sign `payload` as `from` and send it: the reply's status and document.
///
/// A success reply is held to its task's published `#response` schema — the
/// check the router's response-conformance layer makes on the bearer routes,
/// which keys on the `Trust-Task` header this door does not carry.
pub async fn call(
    vtc: &TestVtc,
    from: &Party,
    type_uri: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let recipient = vtc
        .state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .unwrap_or_else(|| TEST_VTC_DID.to_string());
    let (status, doc) = post(vtc, &signed_to(from, &recipient, type_uri, payload).await).await;
    if doc["type"].as_str() == Some(format!("{type_uri}#response").as_str()) {
        assert_conforms(type_uri, &doc);
    }
    (status, doc)
}

/// `doc`'s payload validates against `type_uri`'s published `#response` schema.
pub fn assert_conforms(type_uri: &str, doc: &Value) {
    let schema = vti_specs::schema_index::schema_for(&format!("{type_uri}#response"))
        .unwrap_or_else(|| panic!("{type_uri} publishes no #response schema"));
    trust_tasks_rs::validate::against_schema(schema, &doc["payload"]).unwrap_or_else(|e| {
        panic!("{type_uri}: the response does not match its published schema: {e}\n{doc}")
    });
}

/// The reply's `payload`.
pub fn payload(doc: &Value) -> &Value {
    &doc["payload"]
}

/// A `trust-task-error` reply's `code`, or `None` for a success.
pub fn error_code(doc: &Value) -> Option<&str> {
    if doc["type"].as_str()?.contains("trust-task-error") {
        doc["payload"]["code"].as_str()
    } else {
        None
    }
}

/// Whether `method path`, sent with an administrator's bearer token, reaches
/// an API handler. A path no route serves is `404` or `405`, or — for a `GET`
/// — falls through to the website's static handler, which answers HTML; an API
/// handler answers JSON.
pub async fn bearer_route_served(vtc: &TestVtc, method: &str, path: &str) -> bool {
    let token = vtc.admin_token().await;
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let res = vtc.router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
        return false;
    }
    res.headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"))
}

/// As [`bearer_route_served`], carrying `task` as the `Trust-Task` header the
/// route used to bind — so a mount that still serves another method on the
/// same path answers with its method router (`405`) or its task gate (`415`)
/// rather than a missing-header refusal, and neither reads as served.
pub async fn bearer_route_served_as(vtc: &TestVtc, method: &str, path: &str, task: &str) -> bool {
    let token = vtc.admin_token().await;
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", format!("Bearer {token}"))
        .header("Trust-Task", task)
        .header("Content-Type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let res = vtc.router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    if matches!(
        status,
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::UNSUPPORTED_MEDIA_TYPE
    ) {
        return false;
    }
    res.headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"))
}

/// Store a join criterion directly, as a suite's setup — for a suite whose
/// subject is not the criterion's registration. Registering one through
/// `vtc/schemas/accepts/register` takes the requester's gesture and another
/// administrator's consent (VTI-APV-023), which `join_criteria_consent` holds;
/// a suite that only needs a criterion to exist writes it here, through the
/// store's own checks, as the registration's execution would.
pub async fn seed_criterion(vtc: &TestVtc, mut criterion: Value) {
    criterion["createdAt"] = json!("2026-10-16T00:00:00Z");
    criterion["createdByDid"] = json!("did:key:z6MkSeededCriterion");
    let criterion: vtc_service::schemas::AcceptsCriterion =
        serde_json::from_value(criterion).expect("a criterion");
    vtc_service::schemas::store_accepts(&vtc.state.schemas_ks, &criterion)
        .await
        .expect("store the criterion");
}

/// `acl/grant/0.2`, `acl/update/0.2`, `acl/show/0.2`, `acl/revoke/0.2` and
/// `acl/list/0.3` — the ACL versions this VTC serves.
pub const ACL_GRANT: &str = "https://trusttasks.org/spec/acl/grant/0.2";
pub const ACL_UPDATE: &str = "https://trusttasks.org/spec/acl/update/0.2";
pub const ACL_SHOW: &str = "https://trusttasks.org/spec/acl/show/0.2";
pub const ACL_REVOKE: &str = "https://trusttasks.org/spec/acl/revoke/0.2";
pub const ACL_LIST: &str = "https://trusttasks.org/spec/acl/list/0.3";

/// The `acl/grant/0.2` entry that holds what community role `role` implies:
/// `admin` → `community-admin` acting everywhere at its full ceiling,
/// `moderator` → `moderator`, `issuer` → `credential-officer`, `member` (or
/// anything else) → no administrative role, acting nowhere. The community
/// role is the one the administrative role implies, so no
/// `ext["org.openvtc"].communityRole` is needed.
pub fn acl_entry(subject: &str, role: &str) -> Value {
    let admin_role = match role {
        "admin" => "community-admin",
        "moderator" => "moderator",
        "issuer" => "credential-officer",
        _ => "member",
    };
    let acts = admin_role != "member";
    serde_json::json!({
        "subject": subject,
        "role": admin_role,
        "act": { "scope": if acts { "all" } else { "none" } },
        "keys": { "scope": "none" },
        "capabilities": { "scope": if acts { "ceiling" } else { "none" } },
    })
}

/// An `acl/grant/0.2` payload granting `subject` what community role `role`
/// implies ([`acl_entry`]).
pub fn grant_payload(subject: &str, role: &str) -> Value {
    serde_json::json!({ "entry": acl_entry(subject, role) })
}

/// An `acl/revoke/0.2` payload removing `subject`'s entry.
pub fn revoke_payload(subject: &str) -> Value {
    serde_json::json!({ "subject": subject, "revocation": { "kind": "entry" } })
}

/// `holder`'s Data Integrity presentation of a credential of type `credential`
/// that `issuer` signs with `subject` as its `credentialSubject`, bound to
/// `nonce` and `aud`.
pub async fn data_integrity_vp(
    issuer: &Party,
    holder: &Party,
    credential: &str,
    subject: &Value,
    nonce: &str,
    aud: &str,
) -> Value {
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    let vc = vti_rooms_dtg::test_support::sign_as(
        issuer,
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", credential],
            "issuer": issuer.did,
            "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": subject,
        }),
    )
    .await;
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
            .with_challenge(nonce)
            .with_domain(aud.to_string()),
    )
    .await
    .unwrap();
    vp["proof"] = serde_json::to_value(proof).unwrap();
    vp
}
