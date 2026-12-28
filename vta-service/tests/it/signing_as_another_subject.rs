//! A document that acts at this VTA as its signer is signed as another DID only
//! for a caller that could write that DID's access-control entry
//! (`operations::standing_documents`), through every door a client reaches.
//!
//! In-process harness only. Everything the caller does goes through
//! `/trust-tasks`, as a client's requests do; the provisioning and the caller's
//! own entry are set up directly.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use vta_sdk::provision_integration::http::AdminScope;
use vta_sdk::provision_integration::{
    BootstrapAsk, BootstrapRequest, DidTemplateRef, TemplateBootstrapAsk,
};
use vta_sdk::trust_tasks as t;
use vta_service::operations::provision_integration::{
    AssertionMode, ProvisionIntegrationDeps, ProvisionIntegrationParams, provision_integration,
};
use vta_service::test_support::{
    TestAppContext, build_provisionable_test_app, did_for_seed, provisionable_mediator_vars,
    sign_as_for, super_admin_claims,
};
use vti_common::acl::{AclEntry, Capability, Role, store_acl_entry};
use vti_common::vault::{
    SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultSecret, VaultStatus,
    put_stored_vault_entry,
};

pub(super) const CTX: &str = "shared-ctx";
pub(super) const CALLER: u8 = 0x61;

pub(super) struct World {
    pub(super) router: axum::Router,
    pub(super) ctx: TestAppContext,
    pub(super) vta: String,
    /// The administrator provisioning made: DID X.
    pub(super) x: String,
    /// The caller's own bearer token.
    pub(super) token: String,
}

/// Provision a mediator into [`CTX`] exactly as the SDK's `ProvisionAsk` asks
/// by default (`admin_template: vta-admin`), then give the caller the entry
/// `entry` describes.
pub(super) async fn world(scope: AdminScope, entry: AclEntry) -> World {
    world_in(CTX, scope, entry).await
}

pub(super) async fn world_in(context: &str, scope: AdminScope, entry: AclEntry) -> World {
    let (router, ctx) = build_provisionable_test_app().await;
    let vta = ctx.config.read().await.vta_did.clone().unwrap();
    // The harness seeds `ctx1` by hand at the first context's base path without
    // moving the counter, so the first context created shares it. Take that
    // index with a filler, so CTX has a base of its own as in a real VTA.
    vta_service::contexts::create_context(&ctx.contexts_ks, "filler", "Filler")
        .await
        .unwrap();
    vta_service::contexts::create_context(&ctx.contexts_ks, CTX, "Shared")
        .await
        .unwrap();
    let operator = super_admin_claims();
    store_acl_entry(
        &ctx.acl_ks,
        &AclEntry::new(&operator.did, Role::Admin, "test"),
    )
    .await
    .unwrap();
    if let Some(leaf) = context.strip_prefix(&format!("{CTX}/")) {
        vta_service::operations::contexts::create_context(
            &ctx.contexts_ks,
            &ctx.acl_ks,
            &operator,
            leaf,
            "Child".into(),
            None,
            Some(CTX.into()),
            "test",
        )
        .await
        .unwrap();
    }

    let seed = [7u8; 32];
    let request = BootstrapRequest::sign(
        &seed,
        &did_for_seed(7).0,
        [0u8; 16],
        chrono::Duration::seconds(600),
        None,
        BootstrapAsk::TemplateBootstrap(TemplateBootstrapAsk {
            context_hint: Some(context.into()),
            template: DidTemplateRef {
                name: "didcomm-mediator".into(),
                vars: provisionable_mediator_vars(),
            },
            admin_template: Some(DidTemplateRef {
                name: "vta-admin".into(),
                vars: BTreeMap::new(),
            }),
            note: None,
        }),
    )
    .await
    .unwrap()
    .verify()
    .unwrap();
    let out = provision_integration(
        &ProvisionIntegrationDeps::from(&ctx.state),
        &operator,
        ProvisionIntegrationParams {
            request,
            context: context.into(),
            admin_scope: scope,
            assertion_mode: AssertionMode::PinnedOnly,
            vc_validity: None,
        },
    )
    .await
    .expect("provisioning succeeds");
    assert!(out.summary.admin_rolled_over);

    store_acl_entry(&ctx.acl_ks, &entry).await.unwrap();
    let token = ctx
        .mint_token(&entry.did, &entry.role.to_string(), entry.allowed_contexts)
        .await;
    World {
        router,
        ctx,
        vta,
        x: out.summary.admin_did,
        token,
    }
}

pub(super) fn caller() -> String {
    did_for_seed(CALLER).0
}

fn application() -> AclEntry {
    AclEntry::new(caller(), Role::Application, "test").with_contexts(vec![CTX.into()])
}

pub(super) fn unsigned(w: &World, type_uri: &str, issuer: &str, payload: Value) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": issuer,
        "recipient": w.vta,
        "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "payload": payload,
    })
}

pub(super) async fn post(w: &World, token: Option<&str>, doc: &Value) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/trust-tasks")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.9");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let resp = w
        .router
        .clone()
        .oneshot(
            req.body(Body::from(serde_json::to_vec(doc).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A request the caller makes as itself, with its own key.
pub(super) async fn as_caller(w: &World, type_uri: &str, payload: Value) -> (StatusCode, Value) {
    let mut doc = serde_json::from_value(unsigned(w, type_uri, &caller(), payload)).unwrap();
    sign_as_for(CALLER, "authentication", &mut doc);
    post(w, Some(&w.token), &serde_json::to_value(&doc).unwrap()).await
}

/// The id of X's key, as the caller finds it with `keys/list`.
pub(super) async fn x_key(w: &World) -> String {
    let (status, body) = as_caller(w, t::TASK_KEYS_LIST_0_2, json!({})).await;
    assert_eq!(status, StatusCode::OK, "keys/list: {body}");
    let mb = w.x.strip_prefix("did:key:").unwrap();
    body["payload"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["publicKey"] == mb)
        .unwrap_or_else(|| panic!("the caller sees X's key: {body}"))["keyId"]
        .as_str()
        .unwrap()
        .to_string()
}

/// `keys/sign-document`, asked by the caller.
async fn sign_document(w: &World, key_id: &str, doc: &Value) -> (StatusCode, Value) {
    as_caller(
        w,
        t::TASK_KEYS_SIGN_DOCUMENT_0_1,
        json!({ "keyId": key_id, "document": doc, "proofPurpose": "authentication" }),
    )
    .await
}

/// An unauthenticated `auth/challenge` for `did`, and the unsigned
/// `auth/authenticate` that answers it.
pub(super) async fn authenticate_doc(w: &World, did: &str) -> Value {
    let (status, body) = post(
        w,
        None,
        &unsigned(
            w,
            t::TASK_AUTH_CHALLENGE_0_1,
            did,
            json!({ "subject": did }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "challenge: {body}");
    unsigned(
        w,
        t::TASK_AUTH_AUTHENTICATE_0_3,
        did,
        json!({
            "challenge": body["payload"]["challenge"],
            "sessionId": body["payload"]["sessionId"],
        }),
    )
}

/// Redeem a signed `auth/authenticate`; the access token, for `did`.
pub(super) async fn redeem(w: &World, did: &str, signed: &Value) -> String {
    let (status, body) = post(w, None, signed).await;
    assert_eq!(status, StatusCode::OK, "authenticate: {body}");
    assert_eq!(body["payload"]["session"]["subject"], did, "{body}");
    body["payload"]["tokens"]["accessToken"]
        .as_str()
        .unwrap()
        .to_string()
}

/// `keys/sign-document` of `doc` with `key_id`, refused as the rule refuses:
/// `permissionDenied`, in a text that says nothing of the signer's entry.
async fn refused(w: &World, key_id: &str, doc: &Value) {
    let (status, body) = sign_document(w, key_id, doc).await;
    assert_refusal(status, &body);
}

fn assert_refusal(status: StatusCode, body: &Value) {
    assert!(!status.is_success(), "{body}");
    assert_eq!(body["payload"]["code"], "permissionDenied", "{body}");
    let text = body["payload"]["message"].as_str().unwrap_or_default();
    assert!(text.contains("as a DID other than your own"), "{body}");
    for word in ["administrator", " role", "scope", CTX] {
        assert!(!text.contains(word), "{word}: {body}");
    }
}

/// Sign in as X through `keys/sign-document`; X's token.
async fn sign_in_as_x(w: &World, key_id: &str) -> String {
    let (status, body) = sign_document(w, key_id, &authenticate_doc(w, &w.x).await).await;
    assert_eq!(status, StatusCode::OK, "sign-document: {body}");
    redeem(w, &w.x, &body["payload"]["document"]).await
}

pub(super) fn admin() -> AclEntry {
    AclEntry::new(caller(), Role::Admin, "test").with_contexts(vec![CTX.into()])
}

/// A vault entry in [`CTX`] whose principal is X.
async fn vault_entry_for_x(w: &World, key_id: &str) {
    let stamp = "2026-01-01T00:00:00Z".to_string();
    put_stored_vault_entry(
        &w.ctx.vault_ks,
        &StoredVaultEntry {
            entry: VaultEntry {
                id: "x-entry".into(),
                context_id: CTX.into(),
                targets: vec![SiteTarget::WebOrigin {
                    origin: "https://rp.example".into(),
                }],
                label: "X".into(),
                secret_kind: SecretKind::DidSelfIssued,
                tags: Vec::new(),
                notes: None,
                favicon: None,
                selectors: Vec::new(),
                custom_field_names: Vec::new(),
                attachments: Vec::new(),
                expires_at: None,
                breached_at: None,
                password_changed_at: None,
                created_at: stamp.clone(),
                created_by: None,
                updated_at: stamp,
                updated_by: None,
                last_used_at: None,
                version: 1,
                principal_did: Some(w.x.clone()),
                status: VaultStatus::Active,
                archived_at: None,
                deleted_at: None,
                grace_until: None,
            },
            secret: VaultSecret::DidSelfIssued {
                did: w.x.clone(),
                signing_key_id: key_id.into(),
                secure_notes: None,
            },
        },
    )
    .await
    .unwrap();
}

async fn vault_sign(w: &World, doc: &Value) -> (StatusCode, Value) {
    as_caller(
        w,
        t::TASK_VAULT_SIGN_TRUST_TASK_0_2,
        json!({ "entryId": "x-entry", "unsignedEnvelope": doc }),
    )
    .await
}

#[tokio::test]
async fn a_sign_in_as_another_subject_needs_authority_over_its_entry() {
    let mut narrowed = application();
    narrowed.capabilities = vec![Capability::VaultRead, Capability::SignDocument];
    for (scope, entry) in [
        (AdminScope::Context, application()),
        (AdminScope::Unrestricted, application()),
        (AdminScope::Context, narrowed),
        // An administrator of the context alone, and an unrestricted subject.
        (AdminScope::Unrestricted, admin()),
    ] {
        let w = world(scope, entry).await;
        let key_id = x_key(&w).await;
        refused(&w, &key_id, &authenticate_doc(&w, &w.x).await).await;
    }
}

/// An entry in a parent context reaches the child's keys, and no further.
#[tokio::test]
async fn a_parent_contexts_entry_is_judged_the_same() {
    let child = format!("{CTX}/child");
    let w = world_in(&child, AdminScope::Context, application()).await;
    let key_id = x_key(&w).await;
    refused(&w, &key_id, &authenticate_doc(&w, &w.x).await).await;
    store_acl_entry(&w.ctx.acl_ks, &admin()).await.unwrap();
    let w = World {
        token: w.ctx.mint_token(&caller(), "admin", vec![CTX.into()]).await,
        ..w
    };
    sign_in_as_x(&w, &key_id).await;
}

/// Every family, not the sign-in alone; and a recipient that is this VTA under
/// another spelling, or that is not stated.
#[tokio::test]
async fn each_standing_family_and_each_spelling_of_this_vta_is_covered() {
    let w = world(AdminScope::Context, application()).await;
    let key_id = x_key(&w).await;
    for slug in [
        "auth/authenticate/0.3",
        "auth/authenticate/0.5",
        "auth/refresh/0.2",
        "auth/passkey/login/start/0.1",
        "acl/swap-key/0.1",
        "acl/grant/0.3",
        "acl/change-role/0.3",
        "device/register/0.1",
        "vta/passkey-vms/enroll-submit/0.1",
        "vta/collection/claim/0.1",
        "provision/integration/0.1",
    ] {
        let t = format!("https://trusttasks.org/spec/{slug}");
        refused(&w, &key_id, &unsigned(&w, &t, &w.x, json!({}))).await;
    }
    let doc = authenticate_doc(&w, &w.x).await;
    for recipient in [json!(format!("{}#key-0", w.vta)), json!(null)] {
        let mut doc = doc.clone();
        doc["recipient"] = recipient;
        refused(&w, &key_id, &doc).await;
    }
    let mut unaddressed = doc.clone();
    unaddressed.as_object_mut().unwrap().remove("recipient");
    refused(&w, &key_id, &unaddressed).await;
}

/// The entry may be written while a signed document is still fresh, so a
/// subject with none is not signed for either.
#[tokio::test]
async fn a_subject_with_no_entry_yet_is_not_signed_for() {
    let w = world(AdminScope::Context, application()).await;
    let key_id = x_key(&w).await;
    vti_common::acl::delete_acl_entry(&w.ctx.acl_ks, &w.x)
        .await
        .unwrap();
    refused(&w, &key_id, &authenticate_doc(&w, &w.x).await).await;
}

#[tokio::test]
async fn the_vault_applies_the_same_rule() {
    let mut entry = application();
    entry.capabilities = vec![Capability::VaultRead, Capability::SignTrustTask];
    let w = world(AdminScope::Context, entry).await;
    let key_id = x_key(&w).await;
    vault_entry_for_x(&w, &key_id).await;

    let doc = authenticate_doc(&w, &w.x).await;
    let (status, body) = vault_sign(&w, &doc).await;
    assert_refusal(status, &body);

    // The same sign-in to a community is signed.
    let mut elsewhere = doc.clone();
    elsewhere["recipient"] = json!("did:web:community.example");
    let (status, body) = vault_sign(&w, &elsewhere).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // And here, for a caller whose authority covers X's entry.
    store_acl_entry(&w.ctx.acl_ks, &admin()).await.unwrap();
    let token = w.ctx.mint_token(&caller(), "admin", vec![CTX.into()]).await;
    let w = World { token, ..w };
    let (status, body) = vault_sign(&w, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    redeem(&w, &w.x, &body["payload"]["signedEnvelope"]).await;
}

/// An administrator whose authority covers the subject's entry signs as it, and
/// the subject itself, once in session, signs everything as its own DID.
#[tokio::test]
async fn a_covering_administrator_and_the_subject_itself_are_signed_for() {
    let w = world(AdminScope::Context, admin()).await;
    let key_id = x_key(&w).await;
    let token = sign_in_as_x(&w, &key_id).await;

    // As X, with X's own session: X asks for a sign-in document of its own.
    let ask = unsigned(
        &w,
        t::TASK_KEYS_SIGN_DOCUMENT_0_1,
        &w.x,
        json!({
            "keyId": key_id,
            "document": authenticate_doc(&w, &w.x).await,
            "proofPurpose": "authentication",
        }),
    );
    let (status, body) = sign_document(&w, &key_id, &ask).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // From here only X's authority counts.
    store_acl_entry(&w.ctx.acl_ks, &application())
        .await
        .unwrap();
    let (status, body) = post(&w, Some(&token), &body["payload"]["document"]).await;
    assert_eq!(status, StatusCode::OK, "X signs as itself: {body}");
    redeem(&w, &w.x, &body["payload"]["document"]).await;
}

/// Documents for elsewhere, and ones that are no Trust Task, are signed for any
/// holder of the capability.
#[tokio::test]
async fn other_recipients_and_other_types_are_signed_as_before() {
    let w = world(AdminScope::Context, application()).await;
    let key_id = x_key(&w).await;
    let mut elsewhere = authenticate_doc(&w, &w.x).await;
    for recipient in ["did:web:community.example", "did:webvh:QmOther:vta.example"] {
        elsewhere["recipient"] = json!(recipient);
        let (status, body) = sign_document(&w, &key_id, &elsewhere).await;
        assert_eq!(status, StatusCode::OK, "{recipient}: {body}");
    }
    let mut card = unsigned(
        &w,
        "https://trusttasks.org/spec/vtc/directory/card/publish/0.1",
        &w.x,
        json!({}),
    );
    card["recipient"] = json!("did:web:community.example");
    for doc in [
        card,
        json!({ "type": ["VerifiableCredential"], "issuer": w.x }),
    ] {
        let (status, body) = sign_document(&w, &key_id, &doc).await;
        assert_eq!(status, StatusCode::OK, "{doc}: {body}");
    }
}

/// The rule covers every task addressed here, not the standing families alone,
/// and an answer to a request of this VTA's.
#[tokio::test]
async fn any_task_addressed_here_is_covered() {
    let w = world(AdminScope::Context, application()).await;
    let key_id = x_key(&w).await;
    for slug in [
        "keys/list/0.5",
        "vta/contexts/list/1.0",
        "vault/list/0.1",
        "hcp/grants/list/0.1",
        "credential-exchange/issue/0.1",
        "vta/hosting-account/get/0.1#response",
    ] {
        let t = format!("https://trusttasks.org/spec/{slug}");
        refused(&w, &key_id, &unsigned(&w, &t, &w.x, json!({}))).await;
    }
}

/// A DID with no entry here is a counterparty: its key's holder has its steps
/// signed, and nothing this VTA answers a subject alone.
#[tokio::test]
async fn a_counterparty_with_no_entry_is_signed_for() {
    let w = world(AdminScope::Context, application()).await;
    let key_id = x_key(&w).await;
    vti_common::acl::delete_acl_entry(&w.ctx.acl_ks, &w.x)
        .await
        .unwrap();
    let t = |slug: &str| format!("https://trusttasks.org/spec/{slug}");
    for slug in [
        "credential-exchange/issue/0.1",
        "vta/hosting-account/get/0.1#response",
    ] {
        let doc = unsigned(&w, &t(slug), &w.x, json!({}));
        let (status, body) = sign_document(&w, &key_id, &doc).await;
        assert_eq!(status, StatusCode::OK, "{slug}: {body}");
    }
    let doc = unsigned(&w, &t("keys/list/0.5"), &w.x, json!({}));
    refused(&w, &key_id, &doc).await;
}

/// A fleet manager's sign-in to a VTA of its fleet, as a derived identity.
#[tokio::test]
async fn a_fleet_sign_in_to_another_vta_is_signed() {
    let unrestricted = AclEntry::new(caller(), Role::Admin, "test");
    let w = world(AdminScope::Context, unrestricted).await;
    let mut doc = authenticate_doc(&w, &w.x).await;
    doc["recipient"] = json!("did:webvh:QmFleet:member.example");
    let ask = json!({
        "keyType": "ed25519", "derivationPath": "m/26'/9'/1'", "document": doc,
    });
    let (status, body) = as_caller(&w, t::TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1, ask).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The derived identity is held to the rule here, as every signer is.
#[tokio::test]
async fn a_derived_identity_is_judged_the_same() {
    let mut expiring = AclEntry::new(caller(), Role::Admin, "test");
    expiring.expires_at = Some(vti_common::auth::session::now_epoch() + 3600);
    let w = world(AdminScope::Context, expiring).await;
    let ask = json!({
        "keyType": "ed25519", "derivationPath": "m/26'/9'/1'",
        "document": authenticate_doc(&w, &w.x).await,
    });
    let (status, body) = as_caller(&w, t::TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1, ask).await;
    assert_refusal(status, &body);
}

/// The refusal is recorded under the caller.
#[tokio::test]
async fn a_refusal_is_audited_under_the_caller() {
    let w = world(AdminScope::Context, application()).await;
    let key_id = x_key(&w).await;
    refused(&w, &key_id, &authenticate_doc(&w, &w.x).await).await;
    let rows = w.ctx.state.audit_ks.prefix_iter_raw("log:").await.unwrap();
    let row = rows
        .iter()
        .filter_map(|(_, raw)| serde_json::from_slice::<vta_audit::VtaAuditEnvelope>(raw).ok())
        .find_map(|env| match env.event {
            vta_audit::VtaAuditEvent::VtaOperation(op)
                if op.action == "signing.standing-refused" =>
            {
                Some((env.actor_did_plain, env.target_did_plain, op))
            }
            _ => None,
        })
        .expect("an audit row");
    assert_eq!(row.0.as_deref(), Some(caller().as_str()));
    assert_eq!(row.2.outcome, "denied");
    assert_eq!(row.1.as_deref(), Some(w.x.as_str()));
}

/// Who signed in is the document's issuer: a proof that verifies as another
/// DID is refused, and so is a document that names no issuer, at each version served.
#[tokio::test]
async fn an_authenticate_document_is_proved_by_its_issuer() {
    let w = world(AdminScope::Context, admin()).await;
    for version in ["0.3"] {
        for issuer in [Some(w.x.clone()), None, Some(caller())] {
            let mut doc = authenticate_doc(&w, &caller()).await;
            doc["type"] = json!(format!(
                "https://trusttasks.org/spec/auth/authenticate/{version}"
            ));
            let own = issuer == Some(caller());
            match issuer {
                Some(issuer) => doc["issuer"] = json!(issuer),
                None => {
                    doc.as_object_mut().unwrap().remove("issuer");
                }
            }
            let mut doc = serde_json::from_value(doc).unwrap();
            sign_as_for(CALLER, "authentication", &mut doc);
            let (status, body) = post(&w, None, &serde_json::to_value(&doc).unwrap()).await;
            assert_eq!(status == StatusCode::OK, own, "{version}: {body}");
        }
    }
}

/// A vault entry signs with a key of its own DID, and one naming another's is
/// not written.
#[tokio::test]
async fn a_vault_entry_signs_with_a_key_of_its_own_did() {
    let w = world(AdminScope::Unrestricted, admin()).await;
    let key_id = x_key(&w).await;
    vault_entry_for_x(&w, &key_id).await;
    let (status, body) = relabel(&w).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut stored = vti_common::vault::get_stored_vault_entry(&w.ctx.vault_ks, "x-entry")
        .await
        .unwrap()
        .unwrap();
    stored.secret = VaultSecret::DidSelfIssued {
        did: caller(),
        signing_key_id: key_id,
        secure_notes: None,
    };
    stored.entry.principal_did = Some(caller());
    put_stored_vault_entry(&w.ctx.vault_ks, &stored)
        .await
        .unwrap();
    for recipient in [w.vta.clone(), "did:web:rp.example".to_string()] {
        let mut doc = authenticate_doc(&w, &w.x).await;
        doc["issuer"] = json!(caller());
        doc["recipient"] = json!(recipient);
        let (status, body) = vault_sign(&w, &doc).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["payload"]["code"], "permissionDenied", "{body}");
    }
    let (status, body) = relabel(&w).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

/// Write `x-entry` again as it is stored, under another label.
async fn relabel(w: &World) -> (StatusCode, Value) {
    as_caller(
        w,
        t::TASK_VAULT_UPSERT_0_4,
        json!({
            "id": "x-entry", "contextId": CTX, "label": "again",
            "secretKind": "didSelfIssued",
            "targets": [{ "kind": "webOrigin", "origin": "https://rp.example" }],
        }),
    )
    .await
}
