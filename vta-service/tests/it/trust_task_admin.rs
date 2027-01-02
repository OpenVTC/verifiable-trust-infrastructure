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
        vta_keys::KeyPurpose::DidKeyIdentity,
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
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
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

/// The room scope travels as `ext["org.openvtc.rooms"]`: a grant sets it, the
/// entry renders it back, an update with `null` clears it, and an empty array
/// is kept as "no room" rather than read as "every room".
#[tokio::test]
async fn acl_room_scope_round_trips_through_ext() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;
    let subject = "did:key:z6MkRoomScoped";

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            json!({
                "entry": {
                    "purposes": {"scope": "any"},
                    "subject": subject,
                    "role": "application",
                    "act": {"scope": "contexts", "contexts": ["ctx1"]},
                    "keys": {"scope": "all"},
                    "capabilities": {"scope": "ceiling"},
                    "ext": {"org.openvtc.rooms": ["did:key:zRoomA"]}
                }
            }),
        )
        .await;
    assert!(status.is_success(), "grant: {body}");
    assert_eq!(
        body["entry"]["ext"]["org.openvtc.rooms"],
        json!(["did:key:zRoomA"]),
        "{body}"
    );

    let update =
        |rooms: Value| json!({ "subject": subject, "ext": { "org.openvtc.rooms": rooms } });
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3,
            update(json!([])),
        )
        .await;
    assert!(status.is_success(), "narrow to none: {body}");
    assert_eq!(
        body["entry"]["ext"]["org.openvtc.rooms"],
        json!([]),
        "{body}"
    );

    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3,
            update(Value::Null),
        )
        .await;
    assert!(status.is_success(), "clear: {body}");
    assert!(
        body["entry"]["ext"].get("org.openvtc.rooms").is_none(),
        "cleared: every room, so nothing to say: {body}"
    );
}

/// A room in the scope may carry an end time (`{ "roomId", "until" }`) and the
/// entry a presentation lifetime cap (`org.openvtc.presentation-lifetime-secs`):
/// both round-trip through grant, update, show and list; a room with no end time
/// still renders as a plain string, so an entry with none reads as before; and
/// a cap outside 60 s ..= 4 h is refused.
#[tokio::test]
async fn acl_room_end_times_and_lifetime_cap_round_trip_through_ext() {
    let (app, ctx) = TestApp::new().await;
    let admin = ctx.login(SEED_ADMIN, "admin", vec![]).await;
    let subject = "did:key:z6MkRoomEnded";
    let plain = "did:key:z6MkRoomPlain";

    let grant = |subject: &str, ext: Value| {
        json!({
            "entry": {
                "purposes": {"scope": "any"},
                "subject": subject,
                "role": "application",
                "act": {"scope": "contexts", "contexts": ["ctx1"]},
                "keys": {"scope": "all"},
                "capabilities": {"scope": "ceiling"},
                "ext": ext
            }
        })
    };
    let ended = json!([
        "did:key:zRoomA",
        {"roomId": "did:key:zRoomB", "until": "2030-01-01T00:00:00Z"}
    ]);
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            grant(
                subject,
                json!({
                    "org.openvtc.rooms": ended,
                    "org.openvtc.presentation-lifetime-secs": 3600
                }),
            ),
        )
        .await;
    assert!(status.is_success(), "grant: {body}");
    assert_eq!(body["entry"]["ext"]["org.openvtc.rooms"], ended, "{body}");
    assert_eq!(
        body["entry"]["ext"]["org.openvtc.presentation-lifetime-secs"],
        json!(3600),
        "{body}"
    );
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            grant(plain, json!({"org.openvtc.rooms": ["did:key:zRoomA"]})),
        )
        .await;
    assert!(status.is_success(), "grant plain: {body}");

    // show: the object only where a room has an end time.
    let show = |did: &str| json!({ "subject": did });
    let (_, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3,
            show(subject),
        )
        .await;
    assert_eq!(body["entry"]["ext"]["org.openvtc.rooms"], ended, "{body}");
    let (_, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3,
            show(plain),
        )
        .await;
    assert_eq!(
        body["entry"]["ext"],
        json!({"org.openvtc.rooms": ["did:key:zRoomA"]}),
        "an entry without end times or a cap renders exactly as before: {body}"
    );

    // list: the same two renderings.
    let (_, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    let entries = body["entries"].as_array().expect("entries array");
    let find = |did: &str| {
        entries
            .iter()
            .find(|e| e["subject"] == did)
            .cloned()
            .unwrap()
    };
    assert_eq!(find(subject)["ext"]["org.openvtc.rooms"], ended, "{body}");
    assert_eq!(
        find(subject)["ext"]["org.openvtc.presentation-lifetime-secs"],
        json!(3600)
    );
    assert_eq!(
        find(plain)["ext"],
        json!({"org.openvtc.rooms": ["did:key:zRoomA"]})
    );

    // update: replacing the list replaces the end times; null clears the cap.
    let (status, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3,
            json!({ "subject": subject, "ext": {
                "org.openvtc.rooms": ["did:key:zRoomB"],
                "org.openvtc.presentation-lifetime-secs": null
            }}),
        )
        .await;
    assert!(status.is_success(), "update: {body}");
    assert_eq!(
        body["entry"]["ext"],
        json!({"org.openvtc.rooms": ["did:key:zRoomB"]}),
        "{body}"
    );

    // A cap outside 60 s ..= 4 h, or a malformed room object, is refused and
    // stores nothing.
    for ext in [
        json!({"org.openvtc.presentation-lifetime-secs": 14_401}),
        json!({"org.openvtc.presentation-lifetime-secs": 30}),
        json!({"org.openvtc.rooms": [{"roomId": "did:key:zRoomB", "until": "soon"}]}),
        json!({"org.openvtc.rooms": [{"roomId": "did:key:zRoomB", "floor": "2026-01-01T00:00:00Z"}]}),
    ] {
        let (status, body) = app
            .task(
                &ctx,
                &admin,
                vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3,
                json!({ "subject": subject, "ext": ext }),
            )
            .await;
        assert!(!status.is_success(), "{ext} must be refused: {body}");
        assert_eq!(body["code"], "malformedRequest", "{ext}: {body}");
    }
    let (_, body) = app
        .task(
            &ctx,
            &admin,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3,
            show(subject),
        )
        .await;
    assert_eq!(
        body["entry"]["ext"],
        json!({"org.openvtc.rooms": ["did:key:zRoomB"]}),
        "nothing stored by a refused update: {body}"
    );
}

/// VTI-ACL-053 at the Trust Task level: a context admin whose own entry ends
/// room A and caps its presentations can grant only within both — a grant or
/// an update clearing or extending the end time, or clearing or lengthening the
/// cap, is refused and stores nothing.
#[tokio::test]
async fn acl_end_times_and_cap_are_bounded_by_the_granters_own() {
    let (app, ctx) = TestApp::new().await;
    let scoped = ctx.login(SEED_SCOPED, "admin", vec!["ctx1".into()]).await;
    let end = "2030-01-01T00:00:00Z";
    let end_epoch = affinidi_time::unix_seconds(affinidi_time::parse_rfc3339(end).unwrap()) as u64;
    let mut mine = vti_common::acl::get_acl_entry(ctx.acl_ks(), &scoped.did)
        .await
        .unwrap()
        .unwrap();
    mine.presentation_rooms = Some(["did:key:zRoomA".to_string()].into());
    mine.presentation_room_until = [("did:key:zRoomA".to_string(), end_epoch)].into();
    mine.presentation_lifetime_secs = Some(3_600);
    vti_common::acl::store_acl_entry(ctx.acl_ks(), &mine)
        .await
        .unwrap();

    let subject = "did:key:z6MkBoundedAgent";
    let grant = |ext: Value| {
        json!({
            "entry": {
                "purposes": {"scope": "any"},
                "subject": subject,
                "role": "application",
                "act": {"scope": "contexts", "contexts": ["ctx1"]},
                "keys": {"scope": "all"},
                "capabilities": {"scope": "ceiling"},
                "ext": ext
            }
        })
    };
    let room = |until: Option<&str>| match until {
        None => json!(["did:key:zRoomA"]),
        Some(t) => json!([{ "roomId": "did:key:zRoomA", "until": t }]),
    };
    let cap = "org.openvtc.presentation-lifetime-secs";

    for (what, ext) in [
        (
            "no end time",
            json!({"org.openvtc.rooms": room(None), cap: 3600}),
        ),
        (
            "a later end time",
            json!({"org.openvtc.rooms": room(Some("2030-01-01T00:00:01Z")), cap: 3600}),
        ),
        ("no cap", json!({"org.openvtc.rooms": room(Some(end))})),
        (
            "a longer cap",
            json!({"org.openvtc.rooms": room(Some(end)), cap: 7200}),
        ),
    ] {
        let (status, body) = app
            .task(
                &ctx,
                &scoped,
                vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
                grant(ext),
            )
            .await;
        assert!(
            !status.is_success(),
            "grant with {what} must be refused: {body}"
        );
    }
    let (status, body) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3,
            json!({"subject": subject}),
        )
        .await;
    assert!(
        body["entry"].is_null(),
        "nothing stored by a refused grant: {status} {body}"
    );

    // Within both: an earlier end and a shorter cap.
    let (status, body) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            grant(json!({
                "org.openvtc.rooms": room(Some("2029-01-01T00:00:00Z")),
                cap: 600
            })),
        )
        .await;
    assert!(
        status.is_success(),
        "grant within the granter's own: {body}"
    );

    // Updates clearing or extending either are refused.
    for (what, ext) in [
        (
            "clearing the end time",
            json!({"org.openvtc.rooms": room(None)}),
        ),
        (
            "extending the end time",
            json!({"org.openvtc.rooms": room(Some("2031-01-01T00:00:00Z"))}),
        ),
        ("clearing the room list", json!({"org.openvtc.rooms": null})),
        ("clearing the cap", json!({cap: null})),
        ("lengthening the cap", json!({cap: 7200})),
    ] {
        let (status, body) = app
            .task(
                &ctx,
                &scoped,
                vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3,
                json!({ "subject": subject, "ext": ext }),
            )
            .await;
        assert!(
            !status.is_success(),
            "update {what} must be refused: {body}"
        );
    }
    let (_, body) = app
        .task(
            &ctx,
            &scoped,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3,
            json!({"subject": subject}),
        )
        .await;
    assert_eq!(
        body["entry"]["ext"],
        json!({
            "org.openvtc.rooms": [{"roomId": "did:key:zRoomA", "until": "2029-01-01T00:00:00Z"}],
            cap: 600
        }),
        "nothing changed by a refused update: {body}"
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
    // The key is the super-admin's, so it is named with its owner
    // (`keys/show/0.2`, VTI-B084): a bare name means the caller's own.
    let (status, body) = app
        .task(
            &ctx,
            &scoped_b,
            vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_2,
            json!({"keyId": key_id, "keyOwner": super_admin.did}),
        )
        .await;
    // Out of reach reads as absent (CONVENTIONS §6.4).
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["key"].is_null(),
        "scoped admin should not see another context's key: {body}"
    );

    let scoped_a = ctx
        .login(SEED_SCOPED_A, "admin", vec!["ctx-a".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &scoped_a,
            vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_2,
            json!({"keyId": key_id, "keyOwner": super_admin.did}),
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
        affinidi_time::parse_rfc3339(recorded_at).is_ok(),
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

// ── When a writer departs (VTI-ACL-074 – 079) ─────────────────────────

const SEED_WRITER: u8 = 0x30;
const SEED_DEPENDANT: u8 = 0x31;
const SEED_OTHER_ADMIN: u8 = 0x32;

/// A grant of an administrator of `ctx1` to `subject`, written by `writer`
/// through `acl/grant`, so the stored entry records `writer` as its writer.
async fn grant_admin_of_ctx1(app: &TestApp, ctx: &TestContext, writer: &Caller, subject: &str) {
    let (status, body) = app
        .task(
            ctx,
            writer,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            json!({"entry": {
                "purposes": {"scope": "any"},
                "subject": subject, "role": "admin",
                "act": {"scope": "contexts", "contexts": ["ctx1"]},
                "keys": {"scope": "all"}, "capabilities": {"scope": "ceiling"},
            }}),
        )
        .await;
    assert!(status.is_success(), "grant {subject}: {body}");
}

async fn revoke_v0_4(
    app: &TestApp,
    ctx: &TestContext,
    by: &Caller,
    subject: &str,
    revocation: Value,
) -> (StatusCode, Value) {
    app.task(
        ctx,
        by,
        vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_4,
        json!({"subject": subject, "revocation": revocation}),
    )
    .await
}

/// VTI-ACL-074 – 079 over the wire: a revocation must state its dependants'
/// disposition; a named adopter must be another live administrative entry,
/// never a dependant; a suspended entry confers nothing on any request, is
/// hidden from AclEntry 0.3 readers, is listed by `acl/suspended/list`, and
/// is re-established only by an administrator who could write it — after
/// which it confers its authority again. Every suspension and
/// re-establishment reaches the audit log.
#[tokio::test]
async fn vti_acl_075_revoke_suspend_list_and_reestablish_over_trust_tasks() {
    let (app, ctx) = TestApp::new().await;
    let sup = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let writer = ctx.login(SEED_WRITER, "admin", vec![]).await;
    let dep_did = did_for_seed(SEED_DEPENDANT).0;
    grant_admin_of_ctx1(&app, &ctx, &writer, &dep_did).await;
    // The grant recorded its writer; the dependant logs in on that entry.
    let dep = ctx
        .login(SEED_DEPENDANT, "admin", vec!["ctx1".into()])
        .await;
    let (status, body) = app
        .task(
            &ctx,
            &dep,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    assert!(status.is_success(), "the dependant acts before: {body}");

    // VTI-ACL-076: no disposition, no removal — on 0.3 and 0.4 alike.
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_3,
            json!({"subject": writer.did, "revocation": {"kind": "entry"}}),
        )
        .await;
    assert!(
        !status.is_success(),
        "0.3 cannot state a disposition: {body}"
    );
    assert!(body.to_string().contains("dispositionRequired"), "{body}");
    let (status, body) = revoke_v0_4(&app, &ctx, &sup, &writer.did, json!({"kind": "entry"})).await;
    assert!(!status.is_success());
    assert_eq!(body["code"], "acl/revoke:dispositionRequired", "{body}");

    // An adopter that holds no entry, and one that is itself a dependant.
    for adopter in ["did:key:z6MkNoEntryHere", dep_did.as_str()] {
        let (status, body) = revoke_v0_4(
            &app,
            &ctx,
            &sup,
            &writer.did,
            json!({"kind": "entry", "disposition": {"kind": "adopt", "adopter": adopter}}),
        )
        .await;
        assert!(!status.is_success());
        assert_eq!(
            body["code"], "acl/revoke:adopterNotEntry",
            "{adopter}: {body}"
        );
    }
    assert!(
        vti_common::acl::get_acl_entry(ctx.acl_ks(), &writer.did)
            .await
            .unwrap()
            .is_some(),
        "every refusal leaves the entry in place"
    );

    // Suspend.
    let (status, body) = revoke_v0_4(
        &app,
        &ctx,
        &sup,
        &writer.did,
        json!({"kind": "entry", "disposition": {"kind": "suspend"}}),
    )
    .await;
    assert!(status.is_success(), "{body}");
    assert!(body["entry"].is_null(), "{body}");
    assert_eq!(
        body["dependants"][0]["dependant"]["subject"], dep_did,
        "{body}"
    );
    assert_eq!(body["dependants"][0]["outcome"], "suspended", "{body}");
    assert_eq!(
        body["dependants"][0]["suspension"]["cause"], "revoked",
        "{body}"
    );

    // A suspended entry confers nothing (VTI-ACL-075 item 2).
    let (status, body) = app
        .task(
            &ctx,
            &dep,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    assert!(
        !status.is_success(),
        "a suspended entry confers nothing: {body}"
    );

    // AclEntry 0.3 readers never see it as in force (CONVENTIONS §16).
    let (_, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_3,
            json!({"subject": dep_did}),
        )
        .await;
    assert!(body["entry"].is_null(), "{body}");
    let (_, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    assert!(!body.to_string().contains(&dep_did), "{body}");
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_5,
            json!({"subject": dep_did}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(
        body["entry"]["suspension"]["departed"], writer.did,
        "{body}"
    );

    // acl/suspended/list.
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_1,
            json!({"departed": writer.did}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(
        body["dependants"][0]["dependant"]["subject"], dep_did,
        "{body}"
    );

    // An administrator whose scope does not cover it: not found, and it is
    // listed nothing.
    let other = ctx
        .login(SEED_OTHER_ADMIN, "admin", vec!["ctx-elsewhere".into()])
        .await;
    let (_, body) = app
        .task(
            &ctx,
            &other,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_1,
            json!({}),
        )
        .await;
    assert_eq!(body["dependants"], json!([]), "{body}");
    let reestablish = json!({
        "dependant": {"kind": "entry", "subject": dep_did},
        "departed": writer.did,
    });
    let (status, body) = app
        .task(
            &ctx,
            &other,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1,
            reestablish.clone(),
        )
        .await;
    assert!(!status.is_success());
    assert_eq!(
        body["code"], "acl/suspended/re-establish:notFound",
        "{body}"
    );
    // The dependant cannot re-establish itself.
    let (status, _) = app
        .task(
            &ctx,
            &dep,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1,
            reestablish.clone(),
        )
        .await;
    assert!(!status.is_success());
    assert!(
        vti_common::acl::get_acl_entry(ctx.acl_ks(), &dep_did)
            .await
            .unwrap()
            .unwrap()
            .is_suspended()
    );

    // A stale expectedVersion.
    let mut stale = reestablish.clone();
    stale["expectedVersion"] = json!(999);
    let (_, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1,
            stale,
        )
        .await;
    assert_eq!(
        body["code"], "acl/suspended/re-establish:versionConflict",
        "{body}"
    );

    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1,
            reestablish,
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["adopter"], sup.did, "{body}");
    assert_eq!(body["entry"]["writer"], sup.did, "{body}");
    let (status, body) = app
        .task(
            &ctx,
            &dep,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    assert!(status.is_success(), "re-established, it acts again: {body}");

    // VTI-ACL-079.
    let (_, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_AUDIT_LIST_0_2,
            json!({}),
        )
        .await;
    let text = body.to_string();
    for action in [
        "acl.dependant.suspend",
        "acl.dependant.reestablish",
        "acl.reestablish",
    ] {
        assert!(text.contains(action), "audited {action}: {body}");
    }
}

/// VTI-ACL-075 item 1: an adopter that could write the dependant takes it
/// over, and the dependant goes on acting; a revocation stated compromised
/// transfers nothing even with an adopter named (VTI-ACL-076).
#[tokio::test]
async fn vti_acl_075_an_adopter_takes_over_and_compromised_transfers_nothing() {
    let (app, ctx) = TestApp::new().await;
    let sup = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let writer = ctx.login(SEED_WRITER, "admin", vec![]).await;
    let dep_did = did_for_seed(SEED_DEPENDANT).0;
    grant_admin_of_ctx1(&app, &ctx, &writer, &dep_did).await;
    let dep = ctx
        .login(SEED_DEPENDANT, "admin", vec!["ctx1".into()])
        .await;

    let (status, body) = revoke_v0_4(
        &app,
        &ctx,
        &sup,
        &writer.did,
        json!({"kind": "entry", "disposition": {"kind": "adopt", "adopter": sup.did}}),
    )
    .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["adopter"], sup.did, "{body}");
    assert_eq!(body["dependants"][0]["outcome"], "transferred", "{body}");
    let (status, body) = app
        .task(
            &ctx,
            &dep,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    assert!(
        status.is_success(),
        "transferred, it goes on acting: {body}"
    );
    let (_, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_5,
            json!({"subject": dep_did}),
        )
        .await;
    assert_eq!(body["entry"]["writer"], sup.did, "{body}");

    // The dependant now stands on `sup`'s word: `dep` writes another, and
    // `dep` is revoked as compromised naming `sup` — nothing transfers.
    let leaf = "did:key:z6MkLeafOfDependant";
    grant_admin_of_ctx1(&app, &ctx, &dep, leaf).await;
    let (status, body) = revoke_v0_4(
        &app,
        &ctx,
        &sup,
        &dep_did,
        json!({"kind": "entry", "compromised": true,
               "disposition": {"kind": "adopt", "adopter": sup.did}}),
    )
    .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["dependants"][0]["outcome"], "suspended", "{body}");
    assert_eq!(
        body["dependants"][0]["suspension"]["cause"], "compromised",
        "{body}"
    );
}

const SEED_INITIATOR: u8 = 0x33;

/// The refusals `acl/suspended/list/0.1` and `acl/suspended/re-establish/0.1`
/// declare (VTI-ACL-077, VTI-ACL-078), each driven over the wire.
#[tokio::test]
async fn vti_acl_077_suspended_refusals_carry_their_declared_codes() {
    let (app, ctx) = TestApp::new().await;
    let sup = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let writer = ctx.login(SEED_WRITER, "admin", vec![]).await;
    let dep_did = did_for_seed(SEED_DEPENDANT).0;
    grant_admin_of_ctx1(&app, &ctx, &writer, &dep_did).await;
    let (status, body) = revoke_v0_4(
        &app,
        &ctx,
        &sup,
        &writer.did,
        json!({"kind": "entry", "disposition": {"kind": "suspend"}}),
    )
    .await;
    assert!(status.is_success(), "{body}");
    let reestablish = |subject: &str| {
        json!({
            "dependant": {"kind": "entry", "subject": subject},
            "departed": writer.did,
        })
    };
    let ask = |caller: &'static Caller, payload: Value| {
        let (app, ctx) = (&app, &ctx);
        async move {
            app.task(
                ctx,
                caller,
                vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1,
                payload,
            )
            .await
            .1
        }
    };
    let sup: &'static Caller = Box::leak(Box::new(sup));

    // cursorMismatch: a cursor minted under other filters.
    let (_, body) = app
        .task(
            &ctx,
            sup,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_1,
            json!({"cursor": "not-a-cursor-for-this:1"}),
        )
        .await;
    assert_eq!(body["code"], "acl/suspended/list:cursorMismatch", "{body}");

    // adopterIneligible: a caller without an administrative role.
    let initiator: &'static Caller = Box::leak(Box::new(
        ctx.login(SEED_INITIATOR, "initiator", vec!["ctx1".into()])
            .await,
    ));
    let body = ask(initiator, reestablish(&dep_did)).await;
    assert_eq!(
        body["code"], "acl/suspended/re-establish:adopterIneligible",
        "{body}"
    );

    // dependantExpired: suspended, and past its own expiry.
    let (mut dep, _) = vti_common::acl::get_acl_entry_with_bytes(ctx.acl_ks(), &dep_did)
        .await
        .unwrap()
        .unwrap();
    dep.expires_at = Some(1);
    ctx.acl_ks()
        .insert(format!("acl:{dep_did}"), &dep)
        .await
        .unwrap();
    let body = ask(sup, reestablish(&dep_did)).await;
    assert_eq!(
        body["code"], "acl/suspended/re-establish:dependantExpired",
        "{body}"
    );

    // subjectRevoked: a suspended entry whose subject holds a revocation
    // record overlapping it (here put back past the store's own refusal).
    let revoked = "did:key:z6MkRevokedSubjectHere";
    grant_admin_of_ctx1(&app, &ctx, sup, revoked).await;
    let (status, body) = revoke_v0_4(
        &app,
        &ctx,
        sup,
        revoked,
        json!({"kind": "entry", "disposition": {"kind": "suspend"}}),
    )
    .await;
    assert!(status.is_success(), "{body}");
    let mut back = dep.clone();
    back.did = revoked.into();
    back.expires_at = None;
    ctx.acl_ks()
        .insert(format!("acl:{revoked}"), &back)
        .await
        .unwrap();
    let body = ask(sup, reestablish(revoked)).await;
    assert_eq!(
        body["code"], "acl/suspended/re-establish:subjectRevoked",
        "{body}"
    );
}

/// VTI-ACL-075 before any sweep: a dependant whose writer has lapsed, or
/// whose writer's row is gone, is refused on its next request; an entry with
/// no recorded writer is unaffected.
#[tokio::test]
async fn vti_acl_075_a_dependant_of_a_lapsed_or_vanished_writer_is_refused_before_the_sweep() {
    let (app, ctx) = TestApp::new().await;
    let writer = ctx.login(SEED_WRITER, "admin", vec![]).await;
    let dep_did = did_for_seed(SEED_DEPENDANT).0;
    grant_admin_of_ctx1(&app, &ctx, &writer, &dep_did).await;
    let dep = ctx
        .login(SEED_DEPENDANT, "admin", vec!["ctx1".into()])
        .await;
    let list = |c: &Caller| {
        let (app, ctx) = (&app, &ctx);
        let (seed, did, token) = (c.seed, c.did.clone(), c.token.clone());
        async move {
            app.task(
                ctx,
                &Caller { seed, did, token },
                vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
                json!({}),
            )
            .await
            .0
        }
    };
    assert!(list(&dep).await.is_success());

    // The writer lapses at its expiry; no sweep has run.
    let (mut w, _) = vti_common::acl::get_acl_entry_with_bytes(ctx.acl_ks(), &writer.did)
        .await
        .unwrap()
        .unwrap();
    assert!(
        w.writer_entry.is_none(),
        "the writer itself has no recorded writer"
    );
    w.expires_at = Some(1);
    ctx.acl_ks()
        .insert(format!("acl:{}", writer.did), &w)
        .await
        .unwrap();
    assert!(
        !list(&dep).await.is_success(),
        "a lapsed writer's dependant"
    );

    // The writer's row is gone without a departure.
    vti_common::acl::delete_acl_entry(ctx.acl_ks(), &writer.did)
        .await
        .unwrap();
    assert!(
        !list(&dep).await.is_success(),
        "a vanished writer's dependant"
    );

    // An entry with no recorded writer stands.
    let sup = ctx.login(SEED_SUPER, "admin", vec![]).await;
    assert!(list(&sup).await.is_success());
}

/// Record `creator` as the creator of `context` (stored with `base_path`),
/// as a context create under `context-create` does.
async fn record_creator(ctx: &TestContext, creator: &str, context: &str, base_path: &str) {
    let (entry, bytes) = vti_common::acl::get_acl_entry_with_bytes(ctx.acl_ks(), creator)
        .await
        .unwrap()
        .expect("creator entry");
    let record = vti_common::acl::CreatorRecord::new(context, base_path, &entry).unwrap();
    assert!(
        vti_common::acl::record_context_creator_if_unchanged(
            ctx.acl_ks(),
            &record,
            (creator, bytes)
        )
        .await
        .unwrap()
    );
}

async fn creator_entry_of(ctx: &TestContext, context: &str) -> vti_common::acl::CreatorRecord {
    vti_common::acl::get_creator_record_with_bytes(ctx.acl_ks(), context)
        .await
        .unwrap()
        .expect("creator record")
        .0
}

async fn entry_id_of(ctx: &TestContext, did: &str) -> Option<String> {
    vti_common::acl::get_acl_entry(ctx.acl_ks(), did)
        .await
        .unwrap()
        .unwrap()
        .entry_id
}

/// VTI-ACL-074 – 078 for a context's creator record (VTI-CTX-029 item 3),
/// over the wire: it is a dependant, so revoking its creator needs a
/// disposition; suspended, it is listed with no `entry` to an administrator
/// covering the context and to no one else, and re-established only by an
/// administrator who could have created the context, who becomes its creator.
#[tokio::test]
async fn vti_acl_075_a_creator_record_is_suspended_listed_and_re_established() {
    let (app, ctx) = TestApp::new().await;
    let sup = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let creator = ctx
        .login(SEED_WRITER, "initiator", vec!["ctx1".into()])
        .await;
    record_creator(&ctx, &creator.did, "ctx1/agent", "m/26'/2'/1'/0'").await;

    let (status, body) =
        revoke_v0_4(&app, &ctx, &sup, &creator.did, json!({"kind": "entry"})).await;
    assert!(!status.is_success());
    assert_eq!(body["code"], "acl/revoke:dispositionRequired", "{body}");

    let (status, body) = revoke_v0_4(
        &app,
        &ctx,
        &sup,
        &creator.did,
        json!({"kind": "entry", "disposition": {"kind": "suspend"}}),
    )
    .await;
    assert!(status.is_success(), "{body}");
    let dependant = json!({"kind": "creatorRecord", "resource": "ctx1/agent"});
    assert_eq!(body["dependants"][0]["dependant"], dependant, "{body}");
    assert_eq!(body["dependants"][0]["outcome"], "suspended", "{body}");
    assert!(
        creator_entry_of(&ctx, "ctx1/agent")
            .await
            .suspension
            .is_some()
    );

    // Listed, with no `entry`, to an administrator covering the context.
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_1,
            json!({"kind": "creatorRecord"}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["dependants"][0]["dependant"], dependant, "{body}");
    assert_eq!(
        body["dependants"][0]["suspension"]["departed"], creator.did,
        "{body}"
    );
    assert!(body["dependants"][0].get("entry").is_none(), "{body}");

    // Not to one whose scope does not cover it, who cannot re-establish it.
    let other = ctx
        .login(SEED_OTHER_ADMIN, "admin", vec!["ctx-elsewhere".into()])
        .await;
    let (_, body) = app
        .task(
            &ctx,
            &other,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_1,
            json!({}),
        )
        .await;
    assert_eq!(body["dependants"], json!([]), "{body}");
    let reestablish = json!({"dependant": dependant, "departed": creator.did});
    let (status, body) = app
        .task(
            &ctx,
            &other,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1,
            reestablish.clone(),
        )
        .await;
    assert!(!status.is_success());
    assert_eq!(
        body["code"], "acl/suspended/re-establish:notFound",
        "{body}"
    );

    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1,
            reestablish,
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["adopter"], sup.did, "{body}");
    assert!(body.get("entry").is_none(), "{body}");
    let record = creator_entry_of(&ctx, "ctx1/agent").await;
    assert!(record.suspension.is_none());
    assert_eq!(record.creator_entry, entry_id_of(&ctx, &sup.did).await);
}

/// VTI-ACL-075 item 1 for a creator record: transferred to an adopter that
/// could have created the context; suspended `adopterIneligible` where the
/// named adopter's act scope does not cover the context's parent.
#[tokio::test]
async fn vti_acl_075_a_creator_record_transfers_only_to_an_adopter_that_could_create_it() {
    let (app, ctx) = TestApp::new().await;
    let sup = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let scoped = ctx
        .login(SEED_OTHER_ADMIN, "admin", vec!["ctx-elsewhere".into()])
        .await;
    let creator = ctx
        .login(SEED_WRITER, "initiator", vec!["ctx1".into()])
        .await;
    record_creator(&ctx, &creator.did, "ctx1/a", "m/26'/2'/1'/0'").await;
    let second = ctx
        .login(SEED_DEPENDANT, "initiator", vec!["ctx1".into()])
        .await;
    record_creator(&ctx, &second.did, "ctx1/b", "m/26'/2'/1'/1'").await;

    let (status, body) = revoke_v0_4(
        &app,
        &ctx,
        &sup,
        &creator.did,
        json!({"kind": "entry", "disposition": {"kind": "adopt", "adopter": sup.did}}),
    )
    .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["dependants"][0]["outcome"], "transferred", "{body}");
    let record = creator_entry_of(&ctx, "ctx1/a").await;
    assert!(record.suspension.is_none());
    assert_eq!(record.creator_entry, entry_id_of(&ctx, &sup.did).await);

    let (status, body) = revoke_v0_4(
        &app,
        &ctx,
        &sup,
        &second.did,
        json!({"kind": "entry", "disposition": {"kind": "adopt", "adopter": scoped.did}}),
    )
    .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["dependants"][0]["outcome"], "suspended", "{body}");
    assert_eq!(
        body["dependants"][0]["suspension"]["cause"], "adopterIneligible",
        "{body}"
    );
}

// ── A removal is not a revocation (VTI-ACL-078, AclEntry 0.6) ─────────

/// `acl/revoke/0.5` (`{kind: entry}`) with suspension states `revoked`, as
/// 0.4 does: only a revocation does.
#[tokio::test]
async fn vti_acl_078_revoke_0_5_still_suspends_revoked() {
    let (app, ctx) = TestApp::new().await;
    let sup = ctx.login(SEED_SUPER, "admin", vec![]).await;
    let writer = ctx.login(SEED_WRITER, "admin", vec![]).await;
    let dep_did = did_for_seed(SEED_DEPENDANT).0;
    grant_admin_of_ctx1(&app, &ctx, &writer, &dep_did).await;
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_5,
            json!({"subject": writer.did,
                   "revocation": {"kind": "entry", "disposition": {"kind": "suspend"}}}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(
        body["dependants"][0]["suspension"]["cause"], "revoked",
        "{body}"
    );
    let stored = vti_common::acl::get_acl_entry(ctx.acl_ks(), &dep_did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.suspension.map(|s| s.cause),
        Some(vti_common::acl::SuspensionCause::Revoked)
    );
}

/// VTI-ACL-074, VTI-ACL-078, CONVENTIONS §15 item 8 and §17: a context's
/// deletion removes the entry scoped to it, and what that entry wrote is
/// suspended `removed` — stored, audited and disclosed under that cause on
/// AclEntry 0.6 (`acl/show/0.6`, `acl/list/0.7`, `acl/suspended/list/0.2`,
/// `acl/revoke/0.5`), and never shown to a 0.5-era reader under another: to
/// `acl/show/0.5`, `acl/suspended/list/0.1` and `acl/revoke/0.4` it is an
/// entry that does not exist.
#[tokio::test]
async fn vti_acl_078_a_context_deletion_suspends_removed_and_0_5_readers_never_see_it() {
    let (app, ctx) = TestApp::new().await;
    let sup = ctx.login(SEED_SUPER, "admin", vec![]).await;
    for id in ["rm-a", "rm-b", "rm-c"] {
        let (status, body) = app
            .task(
                &ctx,
                &sup,
                vta_sdk::trust_tasks::TASK_CONTEXTS_CREATE_1_0,
                json!({"id": id, "name": id}),
            )
            .await;
        assert!(status.is_success(), "{body}");
    }
    let all = vec!["rm-a".to_string(), "rm-b".into(), "rm-c".into()];
    let writer = ctx.login(SEED_WRITER, "admin", all.clone()).await;
    let dep_did = did_for_seed(SEED_DEPENDANT).0;
    let (status, body) = app
        .task(
            &ctx,
            &writer,
            vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3,
            json!({"entry": {
                "purposes": {"scope": "any"},
                "subject": dep_did, "role": "admin",
                "act": {"scope": "contexts", "contexts": all},
                "keys": {"scope": "all"}, "capabilities": {"scope": "ceiling"},
            }}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    // The writer is narrowed to `rm-a` (not a departure), so the deletion of
    // `rm-a` takes its last context and removes it.
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_3,
            json!({"subject": writer.did, "revocation": {"kind": "act",
                   "act": {"scope": "contexts", "contexts": ["rm-a"]}}}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_CONTEXTS_DELETE_1_2,
            json!({"id": "rm-a", "force": true}),
        )
        .await;
    assert!(status.is_success(), "{body}");

    // Stored `removed`, with no revocation record for the writer.
    assert!(
        vti_common::acl::get_acl_entry(ctx.acl_ks(), &writer.did)
            .await
            .unwrap()
            .is_none()
    );
    let stored = vti_common::acl::get_acl_entry(ctx.acl_ks(), &dep_did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.suspension.as_ref().map(|s| s.cause),
        Some(vti_common::acl::SuspensionCause::Removed),
        "{stored:?}"
    );
    assert!(
        vti_common::acl::get_revocation_record(ctx.acl_ks(), &writer.did)
            .await
            .unwrap()
            .is_none(),
        "a removal writes no revocation record (VTI-ACL-083)"
    );

    // AclEntry 0.6 readers see it under its own cause.
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_6,
            json!({"subject": dep_did}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["entry"]["suspension"]["cause"], "removed", "{body}");
    assert_eq!(
        body["entry"]["suspension"]["departed"], writer.did,
        "{body}"
    );
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_7,
            json!({}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    let listed = body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["subject"] == dep_did)
        .cloned()
        .unwrap_or_else(|| panic!("listed with its suspension: {body}"));
    assert_eq!(listed["suspension"]["cause"], "removed", "{body}");
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_2,
            json!({}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(
        body["dependants"][0]["dependant"]["subject"], dep_did,
        "{body}"
    );
    assert_eq!(
        body["dependants"][0]["suspension"]["cause"], "removed",
        "{body}"
    );

    // 0.5-era readers: as for an entry that does not exist (§17).
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SHOW_0_5,
            json!({"subject": dep_did}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert!(body["entry"].is_null(), "{body}");
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_SUSPENDED_LIST_0_1,
            json!({}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["dependants"], json!([]), "{body}");
    let (_, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
        )
        .await;
    assert!(!body.to_string().contains(&dep_did), "{body}");
    let narrow = json!({"subject": dep_did, "revocation": {"kind": "act",
                        "act": {"scope": "contexts", "contexts": ["rm-b"]}}});
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_4,
            narrow.clone(),
        )
        .await;
    assert!(!status.is_success(), "{body}");
    assert_eq!(body["code"], "acl/revoke:subjectNotPresent", "{body}");
    assert!(!body.to_string().contains("\"revoked\""), "{body}");
    let unchanged = vti_common::acl::get_acl_entry(ctx.acl_ks(), &dep_did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.allowed_contexts, stored.allowed_contexts);

    // `acl/revoke/0.5` narrows it, and answers under its own cause.
    let (status, body) = app
        .task(
            &ctx,
            &sup,
            vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_5,
            narrow,
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(body["entry"]["suspension"]["cause"], "removed", "{body}");

    // VTI-ACL-079: the suspension's event, which the storage pass moves into
    // the audit log as `cause=removed`, carries the same cause.
    let events = vti_common::acl::list_departure_events(ctx.acl_ks())
        .await
        .unwrap();
    let suspends: Vec<_> = events
        .iter()
        .filter_map(|(_, e)| e.as_ref().ok())
        .filter(|e| e.event == vti_common::acl::DepartureEventKind::Suspend)
        .collect();
    assert!(!suspends.is_empty(), "{events:?}");
    assert!(
        suspends
            .iter()
            .all(|e| e.cause == Some(vti_common::acl::SuspensionCause::Removed)),
        "{suspends:?}"
    );
}

// ── Approval rules and the versions of a task ───────────────────────

/// `pnm approvals require`, over the wire: the reserved row, with the module
/// the rules synthesize to, written with `policy/upsert`.
async fn require(app: &TestApp, ctx: &TestContext, admin: &Caller, task: &str, consent: bool) {
    use vta_sdk::approvals::{
        ApprovalRule, DECLARATIVE_POLICY_ID, DECLARATIVE_POLICY_NAME, DECLARATIVE_POLICY_PRIORITY,
        EXT_KEY_APPROVER_SETS, EXT_KEY_RULES, synthesize_rego,
    };
    let approver = did_for_seed(SEED_OTHER_ADMIN).0;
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
    const KEYS_REVOKE: [&str; 2] = [
        vta_sdk::trust_tasks::TASK_KEYS_REVOKE_0_1,
        vta_sdk::trust_tasks::TASK_KEYS_REVOKE_0_2,
    ];
    const REVOKE: [&str; 3] = [
        vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_3,
        vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_4,
        vta_sdk::trust_tasks::TASK_ACL_REVOKE_0_5,
    ];
    let mut passed = Vec::new();
    for consent in [false, true] {
        for versions in [&KEYS_REVOKE[..], &REVOKE[..]] {
            for named in versions {
                for asked in versions {
                    let (app, ctx) = TestApp::new().await;
                    let admin = setup_context(&app, &ctx, "ver").await;
                    let payload = if versions == KEYS_REVOKE {
                        let (_, key) = app
                            .task(
                                &ctx,
                                &admin,
                                vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_1,
                                json!({"keyType": "ed25519", "contextId": "ver", "label": "k"}),
                            )
                            .await;
                        json!({ "keyId": key["key"]["keyId"] })
                    } else {
                        let subject = did_for_seed(SEED_READER).0;
                        let entry = vti_common::acl::AclEntry::new(&subject, Role::Monitor, "test");
                        vti_common::acl::store_acl_entry(ctx.acl_ks(), &entry)
                            .await
                            .unwrap();
                        json!({ "subject": subject, "revocation": { "kind": "entry" } })
                    };
                    require(&app, &ctx, &admin, named, consent).await;
                    let (status, body) = app.task(&ctx, &admin, asked, payload).await;
                    let short = |u: &str| u.rsplit("/spec/").next().unwrap().to_string();
                    let kind = if consent { "consent" } else { "reauth" };
                    if status.is_success() {
                        let effect = if versions == KEYS_REVOKE {
                            assert_eq!(body["status"], "revoked", "{body}");
                            "the key was revoked"
                        } else {
                            let gone = vti_common::acl::get_acl_entry(
                                ctx.acl_ks(),
                                &did_for_seed(SEED_READER).0,
                            )
                            .await
                            .unwrap()
                            .is_none();
                            assert!(gone, "{body}");
                            "the entry was removed"
                        };
                        passed.push(format!(
                            "{kind} rule on {}, asked as {}: {effect}",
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
