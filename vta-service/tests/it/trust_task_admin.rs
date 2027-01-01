//! Integration coverage for the ACL, Contexts, Keys and Audit slices, ported
//! from the REST `api_integration.rs` suite onto the signed Trust Task
//! dispatcher (`POST /trust-tasks`) after #1858 retired the REST routes these
//! behaviours used to be exercised through.
//!
//! Every test here drives the same operation the deleted REST test did, via
//! the `(method, matched-path) -> Trust Task URI` mapping that used to live in
//! `vta-service::deprecation::SUPERSEDED` (origin/main, before that table was
//! itself deleted alongside the routes). REST status codes are mapped onto the
//! Trust Task error `code` per the HTTPS binding's status table
//! (`trust-tasks-https::status::status_for_code`): `malformedRequest` → 400,
//! `permissionDenied` → 403, `idConflict` → 409, everything else refused
//! (`taskFailed`, extended codes) → 422.
//!
//! SPEC §7.2 item 6 binds a document's in-band `issuer` to the
//! transport-authenticated caller (`auth.did`) whenever `issuer` is present,
//! independent of whether the task requires a proof — so every caller here is
//! a real, derivable `did:key` ([`did_for_seed`]) that can sign as itself,
//! rather than an opaque literal string a REST-only test could get away with.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use vti_common::acl::Role;
use vti_common::auth::jwt::JwtKeys;
use vti_common::auth::session::{Session, SessionState, store_session};

use vta_service::store::KeyspaceHandle;
use vta_service::test_support::{TestAppContext, build_test_app, did_for_seed, sign_as};

// ── Test harness ────────────────────────────────────────────────────

struct TestApp {
    router: axum::Router,
}

/// An authenticated, signing-capable caller: a bearer token plus the seed that
/// derives the same `did:key` the token names, so a document this caller
/// issues can carry a proof the spine verifies as its own issuer.
struct Caller {
    seed: u8,
    #[allow(dead_code)]
    did: String,
    token: String,
}

impl TestApp {
    async fn new() -> (Self, TestContext) {
        let (router, ctx) = build_test_app().await;
        (Self { router }, TestContext { inner: ctx })
    }

    async fn request(&self, req: Request<Body>) -> (StatusCode, Value) {
        let resp = self
            .router
            .clone()
            .oneshot(req)
            .await
            .expect("request failed");
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&body)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&body).to_string()}));
        (status, json)
    }

    /// Dispatch a signed Trust Task and return `(status, payload)` — the
    /// envelope's `payload` member, which is where both the success body and
    /// the error (`code`/`message`/`details`) live.
    async fn task(
        &self,
        ctx: &TestContext,
        caller: &Caller,
        type_uri: &str,
        payload: Value,
    ) -> (StatusCode, Value) {
        let doc = signed_doc(ctx, caller.seed, &uuid_urn(), type_uri, payload);
        let (status, body) = self
            .request(post_auth("/trust-tasks", &caller.token, doc))
            .await;
        (status, body["payload"].clone())
    }
}

struct TestContext {
    inner: TestAppContext,
}

/// A `did:key` the VTA holds in `context` — what `update-did/1.2` requires a
/// context's DID to be.
async fn held_did_key(ctx: &TestContext, context: &str, mb: &str) -> String {
    let did = format!("did:key:{mb}");
    vta_keys::save_key_record(
        &ctx.inner.keys_ks,
        &format!("{did}#{mb}"),
        "m/26'/0'/9'",
        vta_sdk::keys::KeyType::Ed25519,
        mb,
        "",
        Some(context),
        None,
    )
    .await
    .expect("seed a held did:key");
    did
}

impl TestContext {
    fn jwt_keys(&self) -> &Arc<JwtKeys> {
        &self.inner.jwt_keys
    }

    fn sessions_ks(&self) -> &KeyspaceHandle {
        &self.inner.sessions_ks
    }

    fn acl_ks(&self) -> &KeyspaceHandle {
        &self.inner.acl_ks
    }

    /// Mint a token for the `did:key` [`did_for_seed`] derives from `seed`,
    /// with `role` + `contexts` (empty `contexts` is unrestricted — super
    /// admin, for the `admin` role). Bypasses the live challenge-response
    /// handshake, same shortcut the REST-era harness used.
    async fn login(&self, seed: u8, role: &str, contexts: Vec<String>) -> Caller {
        let did = did_for_seed(seed).0;
        self.ensure_token_entry(&did, role, &contexts).await;
        let session_id = format!("sess-{}", uuid::Uuid::new_v4());
        let session = Session {
            session_id: session_id.clone(),
            did: did.clone(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: Vec::new(),
            acr: String::new(),
            acr_expires_at: None,
            token_id: Some("test-jti".into()),
            session_pubkey_b58btc: None,
            not_after: None,
        };
        store_session(self.sessions_ks(), &session)
            .await
            .expect("store session");

        let claims = self
            .jwt_keys()
            .new_claims(
                did.clone(),
                session_id,
                role.to_string(),
                contexts,
                900,
                false,
            )
            .with_jti("test-jti");
        let token = self.jwt_keys().encode(&claims).expect("encode jwt");
        Caller { seed, did, token }
    }

    /// Store the ACL row a token stands for, when there is none — a real
    /// token is only minted for a DID with an entry (VTI-ACL-053).
    async fn ensure_token_entry(&self, did: &str, role: &str, contexts: &[String]) {
        let Ok(role) = Role::parse(role) else {
            return;
        };
        if vti_common::acl::get_acl_entry(self.acl_ks(), did)
            .await
            .expect("read acl")
            .is_none()
        {
            let entry =
                vti_common::acl::AclEntry::new(did, role, "test").with_contexts(contexts.to_vec());
            self.acl_ks()
                .insert(format!("acl:{did}"), &entry)
                .await
                .expect("insert acl");
        }
    }
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn uuid_urn() -> String {
    format!("urn:uuid:{}", uuid::Uuid::new_v4())
}

fn post_auth(uri: &str, token: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

/// A hand-built Trust Task document a conforming VTA accepts: an in-band
/// `recipient` (SPEC §7.2 item 5b, every dispatched spec declares it
/// REQUIRED) and a `proof` from `seed`'s identity (item 7a — 72 of the 109
/// dispatched specs require one, and the issuer/caller identity check runs
/// regardless per the module doc above).
fn signed_doc(ctx: &TestContext, seed: u8, id: &str, type_uri: &str, payload: Value) -> Value {
    let did = did_for_seed(seed).0;
    let mut doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
        "id": id,
        "type": type_uri,
        "issuer": did,
        "recipient": ctx.inner.vta_did,
        "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "payload": payload,
    }))
    .expect("envelope deserialises");
    sign_as(seed, &mut doc);
    serde_json::to_value(&doc).expect("envelope serialises")
}

// Seeds naming each identity a test logs in as — distinct callers need
// distinct seeds so `did_for_seed` gives each one its own `did:key`. Grant
// *targets* that never authenticate (a bare `subject` in a payload) stay
// plain strings; only callers need a seed.
const SEED_ADMIN: u8 = 0x10;
const SEED_SUPER: u8 = 0x11;
const SEED_SCOPED: u8 = 0x12;
const SEED_APP: u8 = 0x13;
const SEED_READER: u8 = 0x14;
const SEED_SCOPED_A: u8 = 0x15;
const SEED_SCOPED_B: u8 = 0x16;

/// Create a context via `contexts/create/1.0`, returning the super-admin
/// caller that made it — reused by callers that just need a context to hang a
/// key or a template off of.
async fn setup_context(app: &TestApp, ctx: &TestContext, id: &str) -> Caller {
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;
    let (status, body) = app
        .task(
            ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
            json!({"id": id, "name": id}),
        )
        .await;
    assert!(status.is_success(), "create context {id}: {body}");
    admin
}

// ── ACL CRUD ───────────────────────────────────────────────────────

#[tokio::test]
async fn acl_create_and_list() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            json!({
                "entry": {
                    "purposes": {"scope": "any"},
                    "subject": "did:key:z6MkNew",
                    "role": "application",
                    "label": "test app",
                    "act": {"scope": "contexts", "contexts": ["ctx1"]},
                    "keys": {"scope": "all"},
                    "capabilities": {"scope": "ceiling"}
                }
            }),
        )
        .await;
    assert!(status.is_success(), "create: {body}");

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().expect("entries array");
    assert!(
        entries.iter().any(|e| e["subject"] == "did:key:z6MkNew"),
        "new entry should be in list: {body}"
    );
}

/// The `direction` filter (#822): the same `scope` reads two opposite ways, so
/// a caller sweeping a subtree to revoke it must be able to ask for the
/// second.
#[tokio::test]
async fn acl_list_filters_a_scope_in_both_directions() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    for (id, parent) in [
        ("acme", None),
        ("eng", Some("acme")),
        ("attestation", Some("acme/eng")),
        ("ops", Some("acme")),
        ("keys", Some("acme/ops")),
    ] {
        let mut req = json!({"id": id, "name": id});
        if let Some(p) = parent {
            req["parent"] = json!(p);
        }
        let (status, body) = app
            .task(
                &ctx,
                &admin,
                vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
                req,
            )
            .await;
        assert!(status.is_success(), "create context {id}: {body}");
    }

    for (did, scope) in [
        ("did:key:z6MkUnitAdmin", "acme/eng"),
        ("did:key:z6MkGateway", "acme/eng/attestation"),
        ("did:key:z6MkOps", "acme/ops/keys"),
    ] {
        let (status, body) = app
            .task(
                &ctx,
                &admin,
                vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
                json!({"entry": {
                    "purposes": {"scope": "any"},
                    "subject": did, "role": "application",
                    "act": {"scope": "contexts", "contexts": [scope]},
                    "keys": {"scope": "all"}, "capabilities": {"scope": "ceiling"},
                }}),
            )
            .await;
        assert!(status.is_success(), "create {did}: {body}");
    }

    let dids = |body: &Value| -> Vec<String> {
        let mut v: Vec<String> = body["entries"]
            .as_array()
            .expect("entries array")
            .iter()
            .map(|e| e["subject"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    };

    // 0.3 has no default direction: a context without one is refused rather
    // than read as acting-in (list item 2).
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({"context": "acme/eng"}),
        )
        .await;
    assert!(!status.is_success(), "a context needs a direction: {body}");
    assert_eq!(body["code"], "malformedRequest", "{body}");

    // actingIn: the unit's own admin, not the leaf under it.
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({"context": "acme/eng", "direction": "actingIn"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let acting_in = dids(&body);
    assert!(acting_in.contains(&"did:key:z6MkUnitAdmin".to_string()));
    assert!(!acting_in.contains(&"did:key:z6MkGateway".to_string()));

    // subtree: the leaf grant a revocation sweep must cut, and nothing from
    // the sibling unit.
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({"context": "acme/eng", "direction": "subtree"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let subtree = dids(&body);
    assert!(subtree.contains(&"did:key:z6MkGateway".to_string()));
    assert!(subtree.contains(&"did:key:z6MkUnitAdmin".to_string()));
    assert!(!subtree.contains(&"did:key:z6MkOps".to_string()));
}

#[tokio::test]
async fn acl_update_sets_step_up_approver() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    let (status, _) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            json!({"entry": {
                "purposes": {"scope": "any"},
                "subject": "did:key:z6MkGrantee2", "role": "application",
                "act": {"scope": "contexts", "contexts": ["ctx1"]},
                "keys": {"scope": "all"}, "capabilities": {"scope": "ceiling"},
            }}),
        )
        .await;
    assert!(status.is_success());

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3,
            json!({"subject": "did:key:z6MkGrantee2", "stepUp": {"approver": "did:key:z6MkApprover"}}),
        )
        .await;
    assert!(
        status.is_success(),
        "update should succeed: {status} {body}"
    );
    assert_eq!(
        body["entry"]["stepUp"]["approver"], "did:key:z6MkApprover",
        "update must set + reflect the step-up approver: {body}"
    );
}

#[tokio::test]
async fn acl_grant_persists_step_up_approver() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            json!({
                "entry": {
                    "purposes": {"scope": "any"},
                    "subject": "did:key:z6MkGrantee",
                    "role": "application",
                    "act": {"scope": "contexts", "contexts": ["ctx1"]},
                    "keys": {"scope": "all"},
                    "capabilities": {"scope": "ceiling"},
                    "stepUp": {"approver": "did:key:z6MkApprover"}
                }
            }),
        )
        .await;
    assert!(status.is_success(), "grant should succeed: {status} {body}");
    assert_eq!(
        body["entry"]["stepUp"]["approver"], "did:key:z6MkApprover",
        "grant must persist + reflect the step-up approver: {body}"
    );
}

#[tokio::test]
async fn acl_application_cannot_manage() {
    let (app, ctx) = TestApp::new().await;
    let application = ctx
        .login(SEED_APP, "application", vec!["ctx1".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &application,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "permissionDenied", "{body}");
}

/// Full lifecycle: grant, show, update (label only — no `role` member;
/// `acl/update` no longer carries one), the compare-and-swapped role
/// transition, a stale `fromRole` conflicting, then revoke.
#[tokio::test]
async fn acl_show_update_change_role_revoke_lifecycle() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    app.task(
        &ctx,
        &admin,
        vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
        json!({"entry": {
            "purposes": {"scope": "any"},
            "subject": "did:key:z6MkTarget", "role": "application", "label": "test",
            "act": {"scope": "contexts", "contexts": ["ctx1"]},
            "keys": {"scope": "all"}, "capabilities": {"scope": "ceiling"},
        }}),
    )
    .await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3,
            json!({"subject": "did:key:z6MkTarget"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["entry"]["role"], "application", "{body}");

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3,
            json!({"subject": "did:key:z6MkTarget", "label": "updated"}),
        )
        .await;
    assert!(status.is_success(), "update: {status} {body}");
    assert_eq!(
        body["entry"]["role"], "application",
        "update must leave the role alone: {body}"
    );

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_CHANGE_ROLE_0_3,
            json!({"subject": "did:key:z6MkTarget", "fromRole": "application", "toRole": "initiator"}),
        )
        .await;
    assert!(status.is_success(), "change-role: {status} {body}");
    assert_eq!(body["entry"]["role"], "initiator", "{body}");

    // A stale `fromRole` is refused — they are `initiator` now.
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_CHANGE_ROLE_0_3,
            json!({"subject": "did:key:z6MkTarget", "fromRole": "application", "toRole": "admin"}),
        )
        .await;
    // `acl/change-role/0.3` declares the compare-and-swap refusal.
    assert!(
        !status.is_success(),
        "a stale fromRole must conflict: {body}"
    );
    assert_eq!(body["code"], "acl/change-role:stateMismatch", "{body}");

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_3,
            json!({"subject": "did:key:z6MkTarget", "revocation": {"kind": "entry"}}),
        )
        .await;
    assert!(status.is_success(), "{status} {body}");

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3,
            json!({"subject": "did:key:z6MkTarget"}),
        )
        .await;
    // "No such entry" is a successful answer in 0.2, not an error.
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["entry"].is_null(),
        "revoked entry must read as gone: {body}"
    );
}

/// The codes AclEntry 0.2's tasks declare, each answered by the VTA where
/// the task's own conformance items say so (and named under the task being
/// processed, never another slug's).
#[tokio::test]
async fn acl_0_2_refusals_carry_their_declared_codes() {
    use vta_sdk::trust_tasks::{
        TASK_ACL_CHANGE_ROLE_0_3, TASK_ACL_GRANT_0_3, TASK_ACL_LIST_0_4, TASK_ACL_REVOKE_0_3,
        TASK_ACL_UPDATE_0_3,
    };
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;
    // `ctx1` is provisioned by the test app.

    let entry = |subject: &str, role: &str, act: Value, caps: Value| {
        json!({"entry": {
            "purposes": {"scope": "any"},
            "subject": subject, "role": role, "act": act,
            "keys": {"scope": "all"}, "capabilities": caps,
        }})
    };
    let ctx1 = json!({"scope": "contexts", "contexts": ["ctx1"]});
    let ceiling = json!({"scope": "ceiling"});
    let code = |body: &Value| body["code"].as_str().unwrap_or_default().to_string();

    // grant: roleNotRecognized, invalidActScope (both directions),
    // unknownCapability, capabilityOutsideCeiling, additiveWithinCeiling.
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            entry("did:key:z6MkG1", "overlord", ctx1.clone(), ceiling.clone()),
        )
        .await;
    assert_eq!(code(&b), "acl/grant:roleNotRecognized", "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            entry(
                "did:key:z6MkG2",
                "reader",
                json!({"scope": "all"}),
                ceiling.clone(),
            ),
        )
        .await;
    assert_eq!(
        code(&b),
        "acl/grant:invalidActScope",
        "reader acting everywhere: {b}"
    );
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            entry(
                "did:key:z6MkG3",
                "admin",
                json!({"scope": "none"}),
                ceiling.clone(),
            ),
        )
        .await;
    assert_eq!(
        code(&b),
        "acl/grant:invalidActScope",
        "admin acting nowhere: {b}"
    );
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            entry(
                "did:key:z6MkG4",
                "reader",
                ctx1.clone(),
                json!({"scope": "listed", "grants": [{"capability": "teleport"}]}),
            ),
        )
        .await;
    assert_eq!(code(&b), "acl/grant:unknownCapability", "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            entry(
                "did:key:z6MkG5",
                "reader",
                ctx1.clone(),
                json!({"scope": "listed", "grants": [{"capability": "key-mint"}]}),
            ),
        )
        .await;
    assert_eq!(code(&b), "acl/grant:capabilityOutsideCeiling", "{b}");
    let (_, b) = app
        .task(&ctx, &admin, TASK_ACL_GRANT_0_3,
            entry("did:key:z6MkG6", "reader", ctx1.clone(),
                json!({"scope": "listed", "grants": [{"capability": "vault-read", "additive": true}]})))
        .await;
    assert_eq!(code(&b), "acl/grant:additiveWithinCeiling", "{b}");

    // A subject to amend, move and revoke.
    let (status, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            entry(
                "did:key:z6MkT",
                "application",
                ctx1.clone(),
                ceiling.clone(),
            ),
        )
        .await;
    assert!(status.is_success(), "{b}");

    // update: notFound, roleChangeNotPermitted, narrowingNotPermitted,
    // invalidActScope, unknownCapability, capabilityOutsideCeiling,
    // additiveWithinCeiling.
    let upd = |extra: Value| {
        let mut p = json!({"subject": "did:key:z6MkT"});
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        p
    };
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_UPDATE_0_3,
            json!({"subject": "did:key:z6MkNobody", "label": "x"}),
        )
        .await;
    assert_eq!(code(&b), "acl/update:notFound", "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_UPDATE_0_3,
            upd(json!({"role": "admin"})),
        )
        .await;
    // The schema refuses a `role` member before the handler sees it (update
    // item 2: the declared code is for a consumer that reached the payload
    // another way).
    assert_eq!(code(&b), "malformedRequest", "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_UPDATE_0_3,
            upd(json!({"act": {"scope": "none"}})),
        )
        .await;
    assert_eq!(code(&b), "acl/update:narrowingNotPermitted", "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_UPDATE_0_3,
            upd(json!({"act": {"scope": "all"}})),
        )
        .await;
    assert_eq!(code(&b), "acl/update:invalidActScope", "{b}");
    let (_, b) = app
        .task(&ctx, &admin, TASK_ACL_UPDATE_0_3,
            upd(json!({"capabilities": {"scope": "listed", "grants": [{"capability": "teleport"}]}})))
        .await;
    assert_eq!(code(&b), "acl/update:unknownCapability", "{b}");
    let (_, b) = app
        .task(&ctx, &admin, TASK_ACL_UPDATE_0_3,
            upd(json!({"capabilities": {"scope": "listed", "grants": [{"capability": "key-mint"}]}})))
        .await;
    assert_eq!(code(&b), "acl/update:capabilityOutsideCeiling", "{b}");
    let (_, b) = app
        .task(&ctx, &admin, TASK_ACL_UPDATE_0_3,
            upd(json!({"capabilities": {"scope": "listed", "grants": [{"capability": "sign", "additive": true}]}})))
        .await;
    assert_eq!(code(&b), "acl/update:additiveWithinCeiling", "{b}");

    // change-role: roleNotRecognized, stateMismatch, capabilityOutsideCeiling.
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_CHANGE_ROLE_0_3,
            json!({"subject": "did:key:z6MkT", "fromRole": "application", "toRole": "overlord"}),
        )
        .await;
    assert_eq!(code(&b), "acl/change-role:roleNotRecognized", "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_CHANGE_ROLE_0_3,
            json!({"subject": "did:key:z6MkT", "fromRole": "reader", "toRole": "initiator"}),
        )
        .await;
    assert_eq!(code(&b), "acl/change-role:stateMismatch", "{b}");
    let (status, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_UPDATE_0_3,
            upd(json!({"capabilities": {"scope": "listed", "grants": [{"capability": "sign"}]}})),
        )
        .await;
    assert!(status.is_success(), "narrow to sign: {b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_CHANGE_ROLE_0_3,
            json!({"subject": "did:key:z6MkT", "fromRole": "application", "toRole": "reader"}),
        )
        .await;
    assert_eq!(
        code(&b),
        "acl/change-role:capabilityOutsideCeiling",
        "a reader holds no sign: {b}"
    );

    // revoke: subjectNotPresent, notNarrowing, invalidActScope.
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_REVOKE_0_3,
            json!({"subject": "did:key:z6MkNobody", "revocation": {"kind": "entry"}}),
        )
        .await;
    assert_eq!(code(&b), "acl/revoke:subjectNotPresent", "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_REVOKE_0_3,
            json!({"subject": "did:key:z6MkT", "revocation": {"kind": "act", "act": ctx1}}),
        )
        .await;
    assert_eq!(code(&b), "acl/revoke:notNarrowing", "{b}");
    let (status, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            entry("did:key:z6MkA", "admin", ctx1.clone(), ceiling.clone()),
        )
        .await;
    assert!(status.is_success(), "{b}");
    let (_, b) = app
        .task(&ctx, &admin, TASK_ACL_REVOKE_0_3,
            json!({"subject": "did:key:z6MkA", "revocation": {"kind": "act", "act": {"scope": "none"}}}))
        .await;
    assert_eq!(
        code(&b),
        "acl/revoke:invalidActScope",
        "an admin acting nowhere: {b}"
    );

    // list: cursorMismatch — a cursor minted under one filter, resumed under
    // another.
    let (status, b) = app
        .task(&ctx, &admin, TASK_ACL_LIST_0_4, json!({"limit": 1}))
        .await;
    assert!(status.is_success(), "{b}");
    let cursor = b["nextCursor"]
        .as_str()
        .expect("more than one entry: a cursor")
        .to_string();
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_LIST_0_4,
            json!({"limit": 1, "role": "admin", "cursor": cursor}),
        )
        .await;
    assert_eq!(code(&b), "acl/list:cursorMismatch", "{b}");
}

// ── Context CRUD ───────────────────────────────────────────────────

#[tokio::test]
async fn context_create_requires_super_admin() {
    let (app, ctx) = TestApp::new().await;

    let scoped = ctx.login(SEED_SCOPED, "admin", vec!["ctx1".into()]).await;
    let (status, body) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
            json!({"id": "new-ctx", "name": "New Context"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let super_admin = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let (status, body) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
            json!({"id": "new-ctx", "name": "New Context"}),
        )
        .await;
    assert!(status.is_success(), "{body}");
}

#[tokio::test]
async fn context_create_get_update_list_delete() {
    let (app, ctx) = TestApp::new().await;
    let super_admin = ctx.login(SEED_SUPER, "admin", vec![]).await;

    let (status, _) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
            json!({"id": "lifecycle", "name": "Test", "description": "A test context"}),
        )
        .await;
    assert!(status.is_success());

    let (status, body) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_GET_1_0,
            json!({"id": "lifecycle"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "Test");
    assert_eq!(body["description"], "A test context");

    let (status, body) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_1_0,
            json!({"id": "lifecycle", "name": "Updated"}),
        )
        .await;
    assert!(status.is_success(), "update: {status} {body}");
    assert_eq!(body["name"], "Updated");

    let (status, body) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_LIST_1_0,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let contexts = body["contexts"].as_array().expect("contexts");
    assert!(contexts.iter().any(|c| c["id"] == "lifecycle"));

    let (status, body) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_DELETE_1_2,
            json!({"id": "lifecycle"}),
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
}

#[tokio::test]
async fn context_admin_can_update_own_context_did() {
    let (app, ctx) = TestApp::new().await;
    let super_admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    let (status, _) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
            json!({"id": "myctx", "name": "My Context"}),
        )
        .await;
    assert!(status.is_success());

    let scoped = ctx.login(SEED_SCOPED, "admin", vec!["myctx".into()]).await;
    let did = held_did_key(&ctx, "myctx", "z6MkMyCtxDid").await;
    let (status, body) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({"id": "myctx", "did": did}),
        )
        .await;
    assert!(status.is_success(), "update did: {status} {body}");
    assert_eq!(body["did"], did.as_str());
}

/// An admin scoped to one context cannot update another's DID — refused
/// (`notFound`, since `contexts/update-did` states that it "does not
/// distinguish 'does not exist' from 'exists but not yours'").
#[tokio::test]
async fn context_admin_cannot_update_other_context_did() {
    let (app, ctx) = TestApp::new().await;
    let super_admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    for id in ["ctx-a", "ctx-b"] {
        app.task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
            json!({"id": id, "name": id}),
        )
        .await;
    }

    let scoped = ctx
        .login(SEED_SCOPED_A, "admin", vec!["ctx-a".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({"id": "ctx-b", "did": "did:webvh:nope:example.com"}),
        )
        .await;
    assert!(!status.is_success(), "{status} {body}");
    assert_eq!(body["code"], "vta/contexts/update-did:notFound", "{body}");

    // The same code for an id that does not exist at all — the two are
    // indistinguishable from outside.
    let (_, absent) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({"id": "ctx-ghost", "did": "did:webvh:nope:example.com"}),
        )
        .await;
    assert_eq!(
        absent["code"], "vta/contexts/update-did:notFound",
        "{absent}"
    );

    // And ctx-b was not modified by the refusal.
    let (_, body) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_GET_1_0,
            json!({"id": "ctx-b"}),
        )
        .await;
    assert_eq!(body["did"], json!(null), "{body}");
}

#[tokio::test]
async fn super_admin_can_update_any_context_did() {
    let (app, ctx) = TestApp::new().await;
    let super_admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    app.task(
        &ctx,
        &super_admin,
        vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
        json!({"id": "anyctx", "name": "Any"}),
    )
    .await;

    let did = held_did_key(&ctx, "anyctx", "z6MkAnyCtxDid").await;
    let (status, body) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({"id": "anyctx", "did": did}),
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(body["did"], did.as_str());
}

#[tokio::test]
async fn non_admin_cannot_update_context_did() {
    let (app, ctx) = TestApp::new().await;
    let super_admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    app.task(
        &ctx,
        &super_admin,
        vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
        json!({"id": "restricted", "name": "R"}),
    )
    .await;

    let application = ctx
        .login(SEED_APP, "application", vec!["restricted".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &application,
            vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({"id": "restricted", "did": "did:webvh:bad:example.com"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

// ── Key management ─────────────────────────────────────────────────

#[tokio::test]
async fn key_create_and_list() {
    let (app, ctx) = TestApp::new().await;
    let admin = setup_context(&app, &ctx, "test").await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
            json!({"keyType": "ed25519", "contextId": "test"}),
        )
        .await;
    assert!(status.is_success(), "create key: {body}");
    assert!(body["key"]["keyId"].is_string(), "{body}");
    assert_eq!(body["key"]["keyType"], "ed25519", "{body}");

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_LIST_0_2,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let keys = body["keys"].as_array().expect("keys array");
    assert!(!keys.is_empty(), "should have at least one key");
}

#[tokio::test]
async fn create_p256_key() {
    let (app, ctx) = TestApp::new().await;
    let admin = setup_context(&app, &ctx, "p256").await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
            json!({"keyType": "p256", "contextId": "p256"}),
        )
        .await;
    assert!(status.is_success(), "create p256: {status} {body}");
    assert_eq!(body["key"]["keyType"], "p256", "{body}");
    assert!(body["key"]["publicKey"].is_string(), "{body}");
}

#[tokio::test]
async fn key_create_revoke_show_lifecycle() {
    let (app, ctx) = TestApp::new().await;
    let admin = setup_context(&app, &ctx, "lc").await;

    let (_, key_body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
            json!({"keyType": "ed25519", "contextId": "lc"}),
        )
        .await;
    let key_id = key_body["key"]["keyId"]
        .as_str()
        .unwrap_or_else(|| panic!("create answers {{ key }}: {key_body}"));
    assert_eq!(key_body["key"]["status"], "active", "{key_body}");

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_REVOKE_0_1,
            json!({"keyId": key_id}),
        )
        .await;
    assert!(status.is_success(), "revoke: {status} {body}");
    assert_eq!(body["status"], "revoked", "{body}");

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_1,
            json!({"keyId": key_id}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["key"]["status"], "revoked", "{body}");
}

#[tokio::test]
async fn key_rename() {
    let (app, ctx) = TestApp::new().await;
    let admin = setup_context(&app, &ctx, "rn").await;

    let (_, key_body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
            json!({"keyType": "ed25519", "contextId": "rn", "label": "original"}),
        )
        .await;
    let key_id = key_body["key"]["keyId"]
        .as_str()
        .unwrap_or_else(|| panic!("create answers {{ key }}: {key_body}"))
        .to_string();

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_RENAME_0_1,
            json!({"keyId": key_id, "newKeyId": "renamed-key"}),
        )
        .await;
    assert!(status.is_success(), "rename: {status} {body}");
    assert_eq!(body["keyId"], "renamed-key", "{body}");
}

#[tokio::test]
async fn seed_list_returns_seeds() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_SEEDS_LIST_1_0,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["seeds"].is_array(), "{body}");
}

#[tokio::test]
async fn reader_can_list_keys() {
    let (app, ctx) = TestApp::new().await;
    let reader = ctx
        .login(SEED_READER, "reader", vec!["test-ctx".into()])
        .await;

    let (status, body) = app
        .task(
            &ctx,
            &reader,
            vta_sdk::trust_tasks::TASK_KEYS_LIST_0_2,
            json!({"contextId": "test-ctx"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn reader_cannot_sign() {
    let (app, ctx) = TestApp::new().await;
    let reader = ctx
        .login(SEED_READER, "reader", vec!["test-ctx".into()])
        .await;

    let (status, body) = app
        .task(
            &ctx,
            &reader,
            vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_1,
            json!({"keyId": "test-key", "payload": "aGVsbG8", "algorithm": "EdDSA"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "permissionDenied", "{body}");
}

#[tokio::test]
async fn reader_cannot_create_key() {
    let (app, ctx) = TestApp::new().await;
    let reader = ctx
        .login(SEED_READER, "reader", vec!["test-ctx".into()])
        .await;

    let (status, body) = app
        .task(
            &ctx,
            &reader,
            vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
            json!({"keyType": "ed25519", "contextId": "test-ctx"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn application_role_cannot_mint_keys() {
    let (app, ctx) = TestApp::new().await;
    let application = ctx
        .login(SEED_APP, "application", vec!["ctx1".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &application,
            vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
            json!({"keyType": "ed25519", "contextId": "ctx1"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn scoped_admin_can_only_access_own_context_keys() {
    let (app, ctx) = TestApp::new().await;
    let super_admin = ctx.login(SEED_SUPER, "admin", vec![]).await;

    for id in ["ctx-a", "ctx-b"] {
        app.task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
            json!({"id": id, "name": id}),
        )
        .await;
    }

    let (status, key_body) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
            json!({"keyType": "ed25519", "contextId": "ctx-a"}),
        )
        .await;
    assert!(status.is_success());
    let key_id = key_body["key"]["keyId"]
        .as_str()
        .unwrap_or_else(|| panic!("create answers {{ key }}: {key_body}"))
        .to_string();

    let scoped_b = ctx
        .login(SEED_SCOPED_B, "admin", vec!["ctx-b".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &scoped_b,
            vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_1,
            json!({"keyId": key_id}),
        )
        .await;
    assert!(
        !status.is_success(),
        "scoped admin should not access other context's key, got {status} {body}"
    );

    let scoped_a = ctx
        .login(SEED_SCOPED_A, "admin", vec!["ctx-a".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &scoped_a,
            vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_1,
            json!({"keyId": key_id}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["key"]["keyId"], key_id, "{body}");
}

/// `keys/import/0.1` refuses its cleartext carrier over HTTPS (hop-by-hop),
/// even though the dispatcher accepts it over DIDComm/TSP (end-to-end): one
/// dispatcher serves all three transports and cannot tell which one carried a
/// given request, so the transport-aware refusal has to be as conservative as
/// the weakest one.
#[tokio::test]
async fn keys_import_refuses_cleartext_over_https() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_1,
            json!({"keyType": "ed25519", "privateKeyMultibase": "z6MkDeadbeefDeadbeefDeadbeef"}),
        )
        .await;
    assert!(
        !status.is_success(),
        "cleartext key over HTTPS must be refused: {status} {body}"
    );
    let rendered = body.to_string();
    assert!(
        rendered.contains("confidential end to end"),
        "the refusal must say why, so an operator can act on it: {rendered}"
    );
}

// ── Audit ──────────────────────────────────────────────────────────

#[tokio::test]
async fn audit_list_requires_admin() {
    let (app, ctx) = TestApp::new().await;

    let application = ctx
        .login(SEED_APP, "application", vec!["ctx1".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &application,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["entries"].is_array(), "{body}");
}

/// The RFC 3339 `from`/`to` bounds must actually bind server-side, not just
/// deserialize.
#[tokio::test]
async fn audit_time_bounds_are_parsed_and_applied() {
    let (app, ctx) = TestApp::new().await;
    let admin = setup_context(&app, &ctx, "aud-bounds").await;
    app.task(
        &ctx,
        &admin,
        vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
        json!({"keyType": "ed25519", "contextId": "aud-bounds"}),
    )
    .await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !body["entries"].as_array().expect("entries").is_empty(),
        "expected some audit entries to filter"
    );

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({"from": "2999-01-01T00:00:00Z"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["entries"].as_array().expect("entries").is_empty(),
        "a far-future `from` must exclude every entry — got {}",
        body["entries"]
    );

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({"to": "2000-01-01T00:00:00Z"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["entries"].as_array().expect("entries").is_empty(),
        "a far-past `to` must exclude every entry — got {}",
        body["entries"]
    );
}

/// The audit log is the whole agent's tail. A context-scoped admin must not
/// read another context's entries just by omitting the filter.
#[tokio::test]
async fn scoped_admin_cannot_read_the_whole_audit_log() {
    let (app, ctx) = TestApp::new().await;
    let scoped = ctx.login(SEED_SCOPED, "admin", vec!["ctx1".into()]).await;

    let (status, body) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a context-scoped admin must not read the unfiltered log: {body}"
    );

    let (status, _) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({"contextId": "ctx2"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({"contextId": "ctx1"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["entries"].is_array(), "{body}");

    let super_admin = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let (status, _) = app
        .task(
            &ctx,
            &super_admin,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn operations_create_audit_entries() {
    let (app, ctx) = TestApp::new().await;
    let admin = setup_context(&app, &ctx, "aud").await;
    app.task(
        &ctx,
        &admin,
        vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
        json!({"keyType": "ed25519", "contextId": "aud"}),
    )
    .await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().expect("entries");
    assert!(!entries.is_empty(), "should have at least 1 audit entry");

    let entry = &entries[0];
    assert!(entry["eventId"].is_string(), "{entry}");
    let recorded_at = entry["recordedAt"]
        .as_str()
        .expect("recordedAt is a string");
    assert!(
        chrono::DateTime::parse_from_rfc3339(recorded_at).is_ok(),
        "recordedAt should be RFC 3339, got {recorded_at}"
    );
    assert!(entry["action"].is_string());
    assert!(entry["actor"].is_string());
}

#[tokio::test]
async fn audit_retention_get_and_update() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_AUDIT_GET_RETENTION_1_0,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["retentionDays"].is_number(), "{body}");

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_AUDIT_UPDATE_RETENTION_1_0,
            json!({"retentionDays": 90}),
        )
        .await;
    assert!(status.is_success(), "update retention: {status} {body}");
    assert_eq!(body["retentionDays"], 90, "{body}");
}

/// Purposes on the ACL (VTI-ACL-100, -105, -107): an entry states them, a
/// grant or amendment may state only purposes the writer's own entry grants,
/// and a narrowing reads back as written.
#[tokio::test]
async fn acl_purposes_are_stated_and_bounded_by_the_writer() {
    use vta_sdk::trust_tasks::{TASK_ACL_GRANT_0_3, TASK_ACL_SHOW_0_3, TASK_ACL_UPDATE_0_3};
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;
    let code = |body: &Value| body["code"].as_str().unwrap_or_default().to_string();
    let grant = |subject: &str, purposes: Value| {
        json!({"entry": {
            "subject": subject, "role": "reader",
            "act": {"scope": "contexts", "contexts": ["ctx1"]},
            "keys": {"scope": "all"}, "capabilities": {"scope": "ceiling"},
            "purposes": purposes,
        }})
    };
    let task_execution = json!({"scope": "listed", "purposes": ["taskExecution"]});

    // VTI-ACL-100: an empty list is not `any`; the published schema refuses it.
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            grant("did:key:z6MkP0", json!({"scope": "listed", "purposes": []})),
        )
        .await;
    assert_eq!(code(&b), "malformedRequest", "{b}");

    // A narrowed grant reads back as written.
    let (status, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            grant("did:key:z6MkP1", task_execution.clone()),
        )
        .await;
    assert!(status.is_success(), "{b}");
    assert_eq!(b["entry"]["purposes"], task_execution, "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_SHOW_0_3,
            json!({"subject": "did:key:z6MkP1"}),
        )
        .await;
    assert_eq!(b["entry"]["purposes"], task_execution, "{b}");

    // VTI-ACL-105 / -107: `any` never grants modelTraining, so a writer
    // holding `any` cannot delegate it.
    let (_, b) = app
        .task(
            &ctx,
            &admin,
            TASK_ACL_GRANT_0_3,
            grant(
                "did:key:z6MkP2",
                json!({"scope": "listed", "purposes": ["modelTraining"]}),
            ),
        )
        .await;
    assert_eq!(code(&b), "acl/grant:purposeOutsideDelegator", "{b}");
    assert_eq!(b["details"]["purposes"], json!(["modelTraining"]), "{b}");

    // A writer whose own entry lists purposes grants within them only.
    let narrowed = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let mut row = vti_common::acl::get_acl_entry(ctx.acl_ks(), &narrowed.did)
        .await
        .unwrap()
        .expect("the narrowed admin's entry");
    row.purposes = vti_common::acl::PurposeScope::listed(["taskExecution"]).unwrap();
    vti_common::acl::store_acl_entry(ctx.acl_ks(), &row)
        .await
        .unwrap();

    let (_, b) = app
        .task(
            &ctx,
            &narrowed,
            TASK_ACL_GRANT_0_3,
            grant("did:key:z6MkP3", json!({"scope": "any"})),
        )
        .await;
    assert_eq!(
        code(&b),
        "acl/grant:purposeOutsideDelegator",
        "a list never delegates any: {b}"
    );
    assert_eq!(b["details"]["purposes"], json!(["any"]), "{b}");
    let (_, b) = app
        .task(
            &ctx,
            &narrowed,
            TASK_ACL_GRANT_0_3,
            grant(
                "did:key:z6MkP3",
                json!({"scope": "listed", "purposes": ["analytics"]}),
            ),
        )
        .await;
    assert_eq!(code(&b), "acl/grant:purposeOutsideDelegator", "{b}");
    assert_eq!(b["details"]["purposes"], json!(["analytics"]), "{b}");
    let (status, b) = app
        .task(
            &ctx,
            &narrowed,
            TASK_ACL_GRANT_0_3,
            grant("did:key:z6MkP3", task_execution.clone()),
        )
        .await;
    assert!(status.is_success(), "within its own purposes: {b}");

    // An amendment widening purposes past the writer's own is refused; one
    // that narrows them stands.
    let (_, b) = app
        .task(
            &ctx,
            &narrowed,
            TASK_ACL_UPDATE_0_3,
            json!({"subject": "did:key:z6MkP1", "purposes": {"scope": "any"}}),
        )
        .await;
    assert_eq!(code(&b), "acl/update:purposeOutsideDelegator", "{b}");
    let (status, b) = app
        .task(&ctx, &admin, TASK_ACL_UPDATE_0_3,
            json!({"subject": "did:key:z6MkP3", "purposes": {"scope": "listed", "purposes": ["taskExecution"]}, "label": "kept"}))
        .await;
    assert!(status.is_success(), "{b}");
    assert_eq!(b["entry"]["purposes"], task_execution, "{b}");
}

// ── Approval rules and the versions of a task ───────────────────────

/// `pnm approvals require`, over the wire: the reserved row, with the module
/// the rules synthesize to, written with `policy/upsert`.
async fn require(app: &TestApp, ctx: &TestContext, admin: &Caller, task: &str, consent: bool) {
    use vta_sdk::approvals::{
        ApprovalRule, DECLARATIVE_POLICY_ID, DECLARATIVE_POLICY_NAME, DECLARATIVE_POLICY_PRIORITY,
        EXT_KEY_APPROVER_SETS, EXT_KEY_RULES, synthesize_rego,
    };
    let approver = did_for_seed(0x32).0;
    let mut entry = vti_common::acl::AclEntry::new(&approver, Role::Monitor, "test");
    entry.approve_scope = vta_sdk::acl::ApproveScope::All;
    vti_common::acl::store_acl_entry(ctx.acl_ks(), &entry)
        .await
        .unwrap();
    vta_service::policy::install_default_policy(&ctx.inner.policy_ks, "2026-07-14T00:00:00Z")
        .await
        .unwrap();
    ctx.inner.config.write().await.policy.enforcement = true;

    let rules = vec![if consent {
        ApprovalRule::consent(task, "ops")
    } else {
        ApprovalRule::reauth(task)
    }];
    let (status, body) = app
        .task(
            ctx,
            admin,
            vta_sdk::trust_tasks::TASK_POLICY_UPSERT_0_3,
            json!({
                "id": DECLARATIVE_POLICY_ID,
                "name": DECLARATIVE_POLICY_NAME,
                "module": synthesize_rego(&rules),
                "appliesTo": [],
                "priority": DECLARATIVE_POLICY_PRIORITY,
                "enabled": true,
                "ext": { EXT_KEY_RULES: rules, EXT_KEY_APPROVER_SETS: { "ops": [approver] } },
            }),
        )
        .await;
    assert!(status.is_success(), "the rule for {task}: {status} {body}");
}

/// An approval rule holds its task in every version this VTA serves: the
/// requester picks the version, so it must not pick whether approval is asked.
#[tokio::test]
async fn a_rule_holds_every_version_of_its_task() {
    const DELETE: [&str; 2] = [
        vta_sdk::trust_tasks::TASK_VTA_MEMORY_DELETE_0_1,
        vta_sdk::trust_tasks::TASK_VTA_MEMORY_DELETE_0_2,
    ];
    let mut passed = Vec::new();
    for consent in [false, true] {
        for named in DELETE {
            for asked in DELETE {
                let (app, ctx) = TestApp::new().await;
                let admin = setup_context(&app, &ctx, "ver").await;
                let (status, body) = app
                    .task(
                        &ctx,
                        &admin,
                        vta_sdk::trust_tasks::TASK_VTA_MEMORY_PUT_0_1,
                        json!({ "contextId": "ver", "key": "k", "value": "v" }),
                    )
                    .await;
                assert!(status.is_success(), "{body}");
                require(&app, &ctx, &admin, named, consent).await;
                let (status, body) = app
                    .task(
                        &ctx,
                        &admin,
                        asked,
                        json!({ "contextId": "ver", "key": "k" }),
                    )
                    .await;
                let short = |u: &str| u.rsplit("/spec/").next().unwrap().to_string();
                let kind = if consent { "consent" } else { "reauth" };
                if status.is_success() {
                    passed.push(format!(
                        "{kind} rule on {}, asked as {}: deleted",
                        short(named),
                        short(asked)
                    ));
                } else {
                    let said = body.to_string();
                    let wanted = if consent {
                        "consent"
                    } else {
                        "step_up_required"
                    };
                    assert!(
                        said.contains(wanted),
                        "{kind} {named} asked as {asked}: refused for another reason: {said}"
                    );
                }
            }
        }
    }
    assert!(
        passed.is_empty(),
        "ran without approval:\n{}",
        passed.join("\n")
    );
}

/// A task and the other name of what it does. The rule for the one holds the
/// other, and nothing changes until it is met.
#[tokio::test]
async fn a_rule_holds_the_act_under_its_other_name() {
    use vta_sdk::trust_tasks as t;
    let put = json!({ "contextId": "act", "namespace": "n", "key": "k", "value": 1 });
    let many = json!({ "contextId": "act", "namespace": "n",
        "writes": [{ "key": "k", "value": 1 }] });
    let subject = did_for_seed(SEED_READER).0;
    let act = json!({ "scope": "contexts", "contexts": ["act"] });
    let widen = json!({ "subject": subject, "act": act });
    let again = json!({ "entry": {
        "subject": subject, "role": "application", "act": act, "keys": { "scope": "all" },
        "capabilities": { "scope": "ceiling" }, "purposes": { "scope": "any" },
    }});
    let destroy = json!({ "id": "v", "force": true });
    let mut ran = Vec::new();
    for consent in [false, true] {
        for (named, asked, payload) in [
            (t::TASK_ACL_GRANT_0_3, t::TASK_ACL_UPDATE_0_3, &widen),
            (t::TASK_ACL_UPDATE_0_3, t::TASK_ACL_GRANT_0_3, &again),
            (t::TASK_VAULT_PURGE_0_1, t::TASK_VAULT_DELETE_0_1, &destroy),
            (
                t::TASK_VAULT_DELETE_0_1,
                t::TASK_VAULT_PURGE_0_1,
                &json!({ "id": "v" }),
            ),
            (
                t::TASK_VTA_APP_STATE_PUT_1_1,
                t::TASK_VTA_APP_STATE_PUT_MANY_1_1,
                &many,
            ),
            (
                t::TASK_VTA_APP_STATE_PUT_MANY_1_1,
                t::TASK_VTA_APP_STATE_PUT_1_1,
                &put,
            ),
        ] {
            let (app, ctx) = TestApp::new().await;
            let admin = setup_context(&app, &ctx, "act").await;
            let entry = vti_common::acl::AclEntry::new(&subject, Role::Application, "test");
            vti_common::acl::store_acl_entry(ctx.acl_ks(), &entry)
                .await
                .unwrap();
            let stored = serde_json::from_value(json!({
                "entry": {
                    "id": "v", "contextId": "act", "label": "v", "secretKind": "password",
                    "targets": [{ "kind": "web-origin", "origin": "https://rp.example" }],
                    "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z",
                    "version": 1, "status": "active",
                },
                "secret": { "kind": "password", "password": "x" },
            }))
            .unwrap();
            vti_common::vault::put_stored_vault_entry(&ctx.inner.vault_ks, &stored)
                .await
                .unwrap();
            require(&app, &ctx, &admin, named, consent).await;
            let (status, body) = app.task(&ctx, &admin, asked, payload.clone()).await;

            let contexts = vti_common::acl::get_acl_entry(ctx.acl_ks(), &subject)
                .await
                .unwrap()
                .unwrap()
                .allowed_contexts;
            let kept = vti_common::vault::get_stored_vault_entry(&ctx.inner.vault_ks, "v")
                .await
                .unwrap()
                .is_some();
            if status.is_success() {
                ran.push(format!(
                    "rule for {named} (consent: {consent}), asked as {asked}: contexts \
                     {contexts:?}, vault entry kept: {kept}, {body}"
                ));
                continue;
            }
            let wanted = if consent {
                "consent"
            } else {
                "step_up_required"
            };
            assert!(body.to_string().contains(wanted), "{named} {asked}: {body}");
            assert!(contexts.is_empty() && kept, "{named} {asked}: changed");
        }
    }
    assert!(ran.is_empty(), "ran without approval:\n{}", ran.join("\n"));
}

/// The rules themselves stay in reach: the only administrator, held to an
/// approval nobody gives, takes the rule back and goes on.
#[tokio::test]
async fn a_rule_under_another_name_never_holds_the_rules_themselves() {
    use vta_sdk::trust_tasks as t;
    let (app, ctx) = TestApp::new().await;
    let admin = setup_context(&app, &ctx, "act").await;
    let subject = did_for_seed(SEED_READER).0;
    let entry = vti_common::acl::AclEntry::new(&subject, Role::Application, "test");
    vti_common::acl::store_acl_entry(ctx.acl_ks(), &entry)
        .await
        .unwrap();
    let widen = json!({ "subject": subject, "act": { "scope": "contexts", "contexts": ["act"] } });
    for by_writing in [true, false] {
        require(&app, &ctx, &admin, t::TASK_ACL_GRANT_0_3, true).await;
        let (status, body) = app
            .task(&ctx, &admin, t::TASK_ACL_UPDATE_0_3, widen.clone())
            .await;
        assert!(!status.is_success(), "{body}");
        if by_writing {
            // The same row with a rule for something else.
            require(&app, &ctx, &admin, t::TASK_KEYS_REVOKE_0_1, true).await;
        } else {
            let id = json!({ "id": vta_sdk::approvals::DECLARATIVE_POLICY_ID });
            let (status, body) = app.task(&ctx, &admin, t::TASK_POLICY_DELETE_0_1, id).await;
            assert!(status.is_success(), "{body}");
        }
        let (status, body) = app
            .task(&ctx, &admin, t::TASK_ACL_UPDATE_0_3, widen.clone())
            .await;
        assert!(status.is_success(), "{body}");
        vti_common::acl::store_acl_entry(ctx.acl_ks(), &entry)
            .await
            .unwrap();
    }
}

/// A rule for `acl/grant` holds an `acl/update` that gives the entry more, and
/// one that only changes its label goes through.
#[tokio::test]
async fn a_rule_for_grants_holds_an_update_that_adds_rights() {
    let update = vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3;
    let (app, ctx) = TestApp::new().await;
    let admin = setup_context(&app, &ctx, "act").await;
    let subject = did_for_seed(SEED_READER).0;
    let entry = vti_common::acl::AclEntry::new(&subject, Role::Application, "test");
    vti_common::acl::store_acl_entry(ctx.acl_ks(), &entry)
        .await
        .unwrap();
    let grant = vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3;
    require(&app, &ctx, &admin, grant, false).await;

    let widen = json!({ "subject": subject, "act": { "scope": "contexts", "contexts": ["act"] } });
    let (status, body) = app.task(&ctx, &admin, update, widen).await;
    assert!(!status.is_success(), "ran without approval: {body}");
    assert!(body.to_string().contains("step_up_required"), "{body}");
    let label = json!({ "subject": subject, "label": "renamed" });
    let (status, body) = app.task(&ctx, &admin, update, label).await;
    assert!(status.is_success(), "{status} {body}");

    let now = vti_common::acl::get_acl_entry(ctx.acl_ks(), &subject)
        .await
        .unwrap()
        .unwrap();
    assert!(now.allowed_contexts.is_empty(), "{now:?}");
    assert_eq!(now.label.as_deref(), Some("renamed"));
}

/// Whatever a policy says of another version, or of a version alone, and also
/// when it fails, an administrator of the whole VTA writes and deletes policies
/// with an ordinary session. One of a single context does not, and a rule for
/// the served version itself holds the task.
#[tokio::test]
async fn the_policies_stay_within_an_administrator_s_reach() {
    use vta_sdk::trust_tasks as t;
    let task = t::TASK_POLICY_UPSERT_0_3.trim_end_matches("/upsert/0.3");
    let row = |id: &str, module: String| vta_service::policy::PolicyModule {
        id: id.into(),
        name: id.into(),
        description: None,
        module,
        applies_to: vec![],
        priority: 300,
        enabled: true,
        version: 1,
        created_at: "2026-07-14T00:00:00Z".into(),
        updated_at: "2026-07-14T00:00:00Z".into(),
        ext: Value::Null,
    };
    let write = json!({
        "id": "another", "name": "another", "appliesTo": [], "priority": 1, "enabled": true,
        "module": "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"allow\"}",
    });
    let delete = json!({ "id": "another" });
    let deny = |named: &str| format!("decision := {{\"decision\": \"deny\"}} if {named}");
    let served = format!(r#"startswith(input.request.typeUri, "{task}/")"#);
    let mut cases = vec![(deny(&served), false)];
    for named in [
        format!(r#"input.request.typeUri == "{task}/upsert/0.2""#),
        format!(r#"input.request.typeUri == "{task}/delete/0.9""#),
        r#"endswith(input.request.typeUri, "/0.2")"#.to_string(),
        r#"endswith(input.request.typeUri, "/upsert/0.4")"#.to_string(),
    ] {
        let fails = format!(
            "{}\ndecision := {{\"decision\": \"allow\"}} if {named}",
            deny(&named)
        );
        cases.extend([(deny(&named), true), (fails, true)]);
    }
    for (body, reached) in cases {
        let (app, ctx) = TestApp::new().await;
        let admin = setup_context(&app, &ctx, "act").await;
        let scoped = ctx
            .login(SEED_SCOPED, "admin", vec!["act".to_string()])
            .await;
        // A rule kept from when an earlier version was served.
        require(&app, &ctx, &admin, t::TASK_ACL_GRANT_0_3, true).await;
        let id = vta_sdk::approvals::DECLARATIVE_POLICY_ID;
        let mut kept = vta_service::policy::storage::get_policy(&ctx.inner.policy_ks, id)
            .await
            .unwrap()
            .unwrap();
        let earlier = format!("{task}/upsert/0.2");
        kept.module = kept.module.replace(t::TASK_ACL_GRANT_0_3, &earlier);
        assert!(kept.module.contains(&earlier));
        kept.ext = serde_json::from_str(
            &kept
                .ext
                .to_string()
                .replace(t::TASK_ACL_GRANT_0_3, &earlier),
        )
        .unwrap();
        vta_service::policy::storage::store_policy(&ctx.inner.policy_ks, &kept)
            .await
            .unwrap();
        let mine = row(
            "mine",
            format!("package vta.policy\nimport rego.v1\n{body}"),
        );
        vta_service::policy::storage::store_policy(&ctx.inner.policy_ks, &mine)
            .await
            .unwrap();
        let another = || async {
            vta_service::policy::storage::get_policy(&ctx.inner.policy_ks, "another")
                .await
                .unwrap()
                .is_some()
        };

        for (uri, payload, there_after) in [
            (t::TASK_POLICY_UPSERT_0_3, &write, true),
            (t::TASK_POLICY_DELETE_0_1, &delete, false),
        ] {
            let before = another().await;
            let (status, said) = app.task(&ctx, &scoped, uri, payload.clone()).await;
            assert!(!status.is_success(), "one context, {uri}: {said}");
            assert_eq!(another().await, before, "one context, {uri}");

            let (status, said) = app.task(&ctx, &admin, uri, payload.clone()).await;
            assert_eq!(status.is_success(), reached, "{uri} under {body}: {said}");
            if reached {
                assert_eq!(another().await, there_after, "{uri} under {body}");
            }
        }
    }
}

/// An administrator of another context is told the same of an entry as if
/// there were none, whatever the rules hold. One of its own context changes it.
#[tokio::test]
async fn an_entry_out_of_reach_is_answered_as_none() {
    use vta_sdk::trust_tasks as t;
    // Without the ids, times and signatures that are new in each answer.
    fn told(mut body: Value) -> Value {
        match &mut body {
            Value::Object(members) => {
                for member in ["id", "threadId", "issuedAt", "approveRequest", "proof"] {
                    members.remove(member);
                }
                for value in members.values_mut() {
                    *value = told(value.take());
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| *v = told(v.take())),
            _ => {}
        }
        body
    }
    let subject = did_for_seed(SEED_READER).0;
    for named in [t::TASK_ACL_GRANT_0_3, t::TASK_ACL_UPDATE_0_3] {
        let (app, ctx) = TestApp::new().await;
        let admin = setup_context(&app, &ctx, "act").await;
        setup_context(&app, &ctx, "other").await;
        let elsewhere = ctx
            .login(SEED_SCOPED_A, "admin", vec!["other".to_string()])
            .await;
        let of_context = ctx
            .login(SEED_SCOPED_B, "admin", vec!["act".to_string()])
            .await;
        require(&app, &ctx, &admin, named, false).await;
        let label = json!({ "subject": subject, "label": "renamed" });
        let same = json!({ "subject": subject,
            "act": { "scope": "contexts", "contexts": ["act"] } });
        let mut answers = Vec::new();
        for there in [false, true] {
            if there {
                let entry = vti_common::acl::AclEntry::new(&subject, Role::Application, "test")
                    .with_contexts(vec!["act".into()]);
                vti_common::acl::store_acl_entry(ctx.acl_ks(), &entry)
                    .await
                    .unwrap();
            }
            for payload in [&label, &same] {
                let (status, body) = app
                    .task(&ctx, &elsewhere, t::TASK_ACL_UPDATE_0_3, payload.clone())
                    .await;
                assert!(!status.is_success(), "{body}");
                answers.push((there, status, told(body)));
            }
        }
        for i in 0..2 {
            let (none, entry) = (&answers[i], &answers[i + 2]);
            assert_eq!((none.1, &none.2), (entry.1, &entry.2), "under {named}");
        }
        // Within reach, and under a rule for `acl/grant` nothing is added.
        let (status, body) = app
            .task(&ctx, &of_context, t::TASK_ACL_UPDATE_0_3, label)
            .await;
        assert_eq!(
            status.is_success(),
            named == t::TASK_ACL_GRANT_0_3,
            "{body}"
        );
    }
}
