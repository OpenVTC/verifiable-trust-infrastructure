//! An administrator whose entry is narrowed changes a DID, a key or a context
//! only with the rights its list carries (`operations::key_authority`), or, for
//! one change, with the approval of parties that may confer them.
//!
//! In-process harness only, as `another_subjects_keys`, whose helpers this uses.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use vta_sdk::provision_integration::http::AdminScope;
use vta_sdk::trust_tasks as t;
use vta_service::test_support::{
    SoftAuthenticator, did_for_seed, sign_as_for, sign_as_test_admin, super_admin_claims,
};
use vti_common::acl::{
    AclEntry, ApproveScope, Capability, Role, delete_acl_entry, get_acl_entry, store_acl_entry,
};

use super::another_subjects_keys::{
    ORIGIN, RP_ID, delete, document_of, enrol, export, over_tsp, update_document, use_passkeys,
    webvh_subject_at, with_callers_key,
};
use super::signing_as_another_subject::{
    CTX, World, admin, as_caller, caller, post, unsigned, world,
};

/// The caller's entry, an administrator of [`CTX`], with `rights` alone.
pub(super) fn with_rights(rights: &[Capability]) -> AclEntry {
    let mut entry = admin();
    entry.capabilities = [&[Capability::RoomPresent], rights].concat();
    entry
}

async fn hold(w: &World, rights: &[Capability]) {
    store_acl_entry(&w.ctx.acl_ks, &with_rights(rights))
        .await
        .unwrap();
}

const MINT: &[Capability] = &[Capability::KeyMint];
pub(super) const BOTH: &[Capability] = &[Capability::KeyMint, Capability::KeyExport];

/// Refused for want of `lacking`, and told what to ask for.
fn refused(what: &str, (status, body): (StatusCode, Value), lacking: &str) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
    let text = body.to_string();
    assert!(text.contains("is not open to"), "{what}: {body}");
    assert!(text.contains(lacking), "{what}: {body}");
    assert!(text.contains("pnm acl update"), "{what}: {body}");
}

fn done(what: &str, (status, body): (StatusCode, Value)) -> Value {
    assert!(status.is_success(), "{what}: {status} {body}");
    body["payload"].clone()
}

/// A request over REST with the caller's token.
pub(super) async fn rest(w: &World, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .uri(path)
        .method(method)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", w.token))
        .header("x-forwarded-for", "192.0.2.1")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = w.router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A key imported over TSP, sealed end to end as an import has to be.
async fn import(w: &World) -> (StatusCode, Value) {
    let mut raw = vec![0x80u8, 0x26];
    raw.extend([0x42u8; 32]);
    let secret = multibase::encode(multibase::Base::Base58Btc, raw);
    let reply = over_tsp(
        w,
        t::TASK_KEYS_IMPORT_0_1,
        json!({ "keyType": "ed25519", "privateKeyMultibase": secret, "contextId": CTX,
                "label": "brought" }),
    )
    .await;
    let status = match reply["payload"]["code"].as_str() {
        None => StatusCode::OK,
        Some("permissionDenied") => StatusCode::FORBIDDEN,
        Some(other) => panic!("{other}: {reply}"),
    };
    (status, reply)
}

/// `did`'s document with a service, and no key, added.
async fn with_a_service(w: &World, did: &str, n: u8) -> Value {
    let mut doc = document_of(w, did).await;
    doc["service"] = json!([{ "id": format!("{did}#site{n}"), "type": "LinkedDomains",
        "serviceEndpoint": "https://site.example/" }]);
    doc
}

/// A DID this VTA keeps in [`CTX`] that is no access-control subject.
pub(super) async fn did_of_context(w: &World, url: &str) -> String {
    let did = webvh_subject_at(w, url, vec![CTX.into()], false).await;
    delete_acl_entry(&w.ctx.acl_ks, &did).await.unwrap();
    did
}

/// The first key `did`'s document lists.
async fn first_key(w: &World, did: &str) -> String {
    document_of(w, did).await["verificationMethod"][0]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A template named `name` whose document lists the caller's own key.
fn template_with_callers_key(name: &str) -> Value {
    let mut template =
        serde_json::to_value(vta_sdk::did_templates::load_embedded("didcomm-mediator").unwrap())
            .unwrap();
    template["name"] = json!(name);
    template["document"]["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "{DID}#listed", "type": "Multikey", "controller": "{DID}",
            "publicKeyMultibase": caller().strip_prefix("did:key:").unwrap(),
        }));
    template
}

/// Every change to a DID, a key or a context, by an administrator without the
/// rights, then with them.
#[tokio::test]
async fn a_change_to_a_did_or_a_key_needs_the_rights_for_it() {
    let w = world(AdminScope::Context, with_rights(&[])).await;
    use_passkeys(&w).await;
    // The context acts as the DID created last, and `spare` can be deleted.
    let spare = did_of_context(&w, "https://first.example/").await;
    let y = did_of_context(&w, "https://second.example/").await;
    let service = with_a_service(&w, &y, 1).await;
    let (listed, _) = with_callers_key(&w, &y).await;
    let a = SoftAuthenticator::new(0x33);
    let key = first_key(&w, &y).await;
    let did = json!({ "did": y });
    let move_to = json!({ "id": CTX, "did": y });
    let end = json!({ "id": CTX, "force": true, "abandonHostCopies": true });
    let before = document_of(&w, &y).await;

    // Without either right, nothing.
    let lack = "key-mint";
    refused("update", update_document(&w, &y, &service).await, lack);
    refused(
        "update, a key",
        update_document(&w, &y, &listed).await,
        lack,
    );
    refused("enrolment", enrol(&w, &y, &a).await, lack);
    refused(
        "enrolment over REST",
        rest(
            &w,
            "POST",
            "/did/verification-methods/passkey/challenge",
            did.clone(),
        )
        .await,
        lack,
    );
    refused("import", import(&w).await, lack);
    for (task, payload) in [
        (t::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0, &did),
        (t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, &did),
        (t::TASK_KEYS_REVOKE_0_1, &json!({ "keyId": key })),
        (t::TASK_CONTEXTS_UPDATE_DID_1_2, &move_to),
        (t::TASK_CONTEXTS_DELETE_1_2, &end),
    ] {
        refused(task, as_caller(&w, task, payload.clone()).await, lack);
    }
    refused("deletion", delete(&w, &y).await, lack);
    assert_eq!(document_of(&w, &y).await, before);

    // With `key-mint`, what takes in no key of the caller's.
    hold(&w, MINT).await;
    refused(
        "update, a key",
        update_document(&w, &y, &listed).await,
        "key-export",
    );
    refused("enrolment", enrol(&w, &y, &a).await, "key-export");
    done("update", update_document(&w, &y, &service).await);
    let brought = done("import", import(&w).await);
    let brought = brought["key"]["keyId"]
        .as_str()
        .unwrap_or_else(|| panic!("{brought}"));
    for (task, payload) in [
        (t::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0, &did),
        (t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, &did),
        (t::TASK_KEYS_REVOKE_0_1, &json!({ "keyId": brought })),
        (t::TASK_CONTEXTS_UPDATE_DID_1_2, &move_to),
    ] {
        done(task, as_caller(&w, task, payload.clone()).await);
    }
    done("deletion", delete(&w, &spare).await);

    // With both, a key of its own too.
    hold(&w, BOTH).await;
    let (listed, vm) = with_callers_key(&w, &y).await;
    done("update, a key", update_document(&w, &y, &listed).await);
    assert!(document_of(&w, &y).await.to_string().contains(&vm));

    hold(&w, MINT).await;
    done(
        "context deletion",
        as_caller(&w, t::TASK_CONTEXTS_DELETE_1_2, end).await,
    );
}

/// Each step of an enrolment asks, and so does the passkey's removal.
#[tokio::test]
async fn a_passkey_comes_and_goes_with_the_rights_for_it() {
    let w = world(AdminScope::Context, with_rights(BOTH)).await;
    use_passkeys(&w).await;
    let y = did_of_context(&w, "https://second.example/").await;
    let a = SoftAuthenticator::new(0x33);
    let started = done(
        "start",
        as_caller(
            &w,
            t::TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2,
            json!({ "did": y }),
        )
        .await,
    );
    let r = a.register(RP_ID, ORIGIN, started["challenge"].as_str().unwrap());
    let answer = json!({
        "did": y, "ceremonyId": started["ceremonyId"], "credentialId": r.credential_id,
        "publicKeyMultibase": r.public_key_multibase, "coseAlgorithm": r.cose_algorithm,
        "attestationObject": r.attestation_object, "clientDataJSON": r.client_data_json,
        "authenticatorData": r.authenticator_data, "transports": [],
    });
    hold(&w, MINT).await;
    refused(
        "submit over REST",
        rest(
            &w,
            "POST",
            "/did/verification-methods/passkey",
            answer.clone(),
        )
        .await,
        "key-export",
    );
    refused(
        "submit",
        as_caller(&w, t::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2, answer.clone()).await,
        "key-export",
    );
    hold(&w, BOTH).await;
    let enrolled = done(
        "submit",
        as_caller(&w, t::TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2, answer).await,
    );
    let vm = enrolled["verificationMethod"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{enrolled}"))
        .to_string();
    let fragment = vm.rsplit('#').next().unwrap();

    hold(&w, &[]).await;
    let removal = json!({ "did": y, "fragment": fragment });
    refused(
        "removal",
        as_caller(&w, t::TASK_PASSKEY_VMS_REVOKE_0_1, removal.clone()).await,
        "key-mint",
    );
    refused(
        "removal over REST",
        rest(
            &w,
            "DELETE",
            &format!("/did/verification-methods/passkey/{fragment}?did={y}"),
            Value::Null,
        )
        .await,
        "key-mint",
    );
    assert!(document_of(&w, &y).await.to_string().contains(&vm));
    hold(&w, MINT).await;
    done(
        "removal",
        as_caller(&w, t::TASK_PASSKEY_VMS_REVOKE_0_1, removal).await,
    );
    assert!(!document_of(&w, &y).await.to_string().contains(&vm));
}

/// An entry limited to named keys changes no DID, whatever its list.
#[tokio::test]
async fn an_entry_limited_to_named_keys_changes_no_did() {
    let w = world(AdminScope::Context, admin()).await;
    let y = did_of_context(&w, "https://second.example/").await;
    let mut me = admin();
    me.allowed_keys = Some([first_key(&w, &y).await].into());
    store_acl_entry(&w.ctx.acl_ks, &me).await.unwrap();
    let doc = with_a_service(&w, &y, 1).await;
    refused(
        "update",
        update_document(&w, &y, &doc).await,
        "limited to named keys",
    );
    // An entry that is not narrowed, and one that adds to its role.
    let mut me = admin();
    me.capabilities = vec![Capability::PersonaHolder];
    store_acl_entry(&w.ctx.acl_ks, &me).await.unwrap();
    let (doc, _) = with_callers_key(&w, &y).await;
    done("update", update_document(&w, &y, &doc).await);
}

/// A template's document reaches every DID made from it.
#[tokio::test]
async fn a_did_template_is_written_with_the_rights_of_a_key_in_a_document() {
    let w = world(AdminScope::Context, with_rights(MINT)).await;
    let template = template_with_callers_key("shared");
    let create = json!({ "contextId": CTX, "template": template });
    let update = json!({ "contextId": CTX, "name": "shared", "template": template });
    let task = t::TASK_DID_TEMPLATES_CREATE_3_1;
    refused(
        "create",
        as_caller(&w, task, create.clone()).await,
        "key-export",
    );
    hold(&w, BOTH).await;
    done("create", as_caller(&w, task, create).await);
    hold(&w, MINT).await;
    let task = t::TASK_DID_TEMPLATES_UPDATE_3_1;
    refused(
        "update",
        as_caller(&w, task, update.clone()).await,
        "key-export",
    );
    hold(&w, BOTH).await;
    done("update", as_caller(&w, task, update).await);

    // Another administrator's DID lists the key.
    let operator = super_admin_claims();
    let token = w.ctx.mint_token(&operator.did, "admin", vec![]).await;
    let mut doc = serde_json::from_value(unsigned(
        &w,
        t::TASK_WEBVH_DIDS_CREATE_1_2,
        &operator.did,
        json!({ "contextId": CTX, "url": "https://made.example/", "template": "shared",
                "templateContext": CTX, "templateVars": {
                    "URL": "https://made.example", "WS_URL": "wss://made.example/ws" } }),
    ))
    .unwrap();
    sign_as_test_admin(&mut doc);
    let made = done(
        "a DID from the template",
        post(&w, Some(&token), &serde_json::to_value(&doc).unwrap()).await,
    );
    let doc = document_of(&w, made["did"].as_str().unwrap()).await;
    assert!(
        doc.to_string()
            .contains(caller().strip_prefix("did:key:").unwrap()),
        "{doc}"
    );

    hold(&w, &[]).await;
    let gone = json!({ "contextId": CTX, "name": "shared" });
    let task = t::TASK_DID_TEMPLATES_DELETE_2_0;
    refused(
        "deletion",
        as_caller(&w, task, gone.clone()).await,
        "key-mint",
    );
    hold(&w, MINT).await;
    done("deletion", as_caller(&w, task, gone).await);
}

// ─── one change, approved ────────────────────────────────────────────────────

pub(super) const APPROVER: u8 = 0x71;

pub(super) fn approver() -> String {
    did_for_seed(APPROVER).0
}

/// Every DID update needs one approval of the set `operators`, whoever asks:
/// the rule itself lets a requester approve.
async fn approvals(w: &World, operators: Vec<String>) {
    approvals_of(w, t::TASK_WEBVH_DIDS_UPDATE_1_5, operators).await;
}

/// As [`approvals`], for `task`.
async fn approvals_of(w: &World, task: &str, operators: Vec<String>) {
    use vta_service::policy::PolicyModule;
    {
        let mut cfg = w.ctx.config.write().await;
        cfg.policy.enforcement = true;
        cfg.policy
            .approver_sets
            .insert("operators".into(), operators);
    }
    let stamp = "2026-07-14T00:00:00Z".to_string();
    vta_service::policy::storage::store_policy(
        &w.ctx.policy_ks,
        &PolicyModule {
            id: "approvals".into(),
            name: "approvals".into(),
            description: None,
            module: format!(
                r#"package vta.policy
import rego.v1
asked := input.request.typeUri == "{task}"
decision := {{"decision": "requireConsent", "requireConsent": {{"approverSet": "operators", "minApprovals": 1, "excludeRequester": false}}}} if asked
decision := {{"decision": "allow"}} if not asked
"#
            ),
            applies_to: vec![],
            priority: 0,
            enabled: true,
            version: 1,
            created_at: stamp.clone(),
            updated_at: stamp,
            ext: Value::Null,
        },
    )
    .await
    .unwrap();
}

pub(super) async fn name(w: &World, entry: &AclEntry) {
    store_acl_entry(&w.ctx.acl_ks, entry).await.unwrap();
}

/// An entry with approve authority over `scope` and no other.
pub(super) fn approve_only(scope: ApproveScope) -> AclEntry {
    let mut entry = AclEntry::new(approver(), Role::Monitor, "test");
    entry.approve_scope = scope;
    entry
}

fn administrator_with(rights: &[Capability]) -> AclEntry {
    let mut entry = with_rights(rights);
    entry.did = approver();
    entry
}

/// The approval asked for in `held`, given with the key of `seed`.
pub(super) async fn approve(w: &World, seed: u8, held: &Value) -> (StatusCode, Value) {
    let did = did_for_seed(seed).0;
    let entry = get_acl_entry(&w.ctx.acl_ks, &did).await.unwrap().unwrap();
    let token = w
        .ctx
        .mint_token(&did, &entry.role.to_string(), entry.allowed_contexts)
        .await;
    let details = &held["payload"]["details"];
    let mut doc = serde_json::from_value(unsigned(
        w,
        t::TASK_TASK_CONSENT_DECISION_0_2,
        &did,
        json!({ "challenge": details["challenge"], "payloadDigest": details["payloadDigest"],
                "decision": "approve" }),
    ))
    .unwrap();
    sign_as_for(seed, "assertionMethod", &mut doc);
    post(w, Some(&token), &serde_json::to_value(&doc).unwrap()).await
}

/// Held for an approval, which `answer` asks for.
fn held(what: &str, (status, body): (StatusCode, Value)) -> Value {
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {body}");
    assert_eq!(
        body["payload"]["details"]["reason"], "auth:consent_required",
        "{what}: {body}"
    );
    body
}

/// Refused at once: nobody named may confer it.
fn nobody_may(what: &str, (status, body): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
    assert!(
        body.to_string().contains("consent cannot confer"),
        "{what}: {body}"
    );
}

/// An approval carries the one change that was shown, once, for a caller
/// without the rights.
#[tokio::test]
async fn an_approved_change_is_the_one_shown() {
    for who in [
        administrator_with(BOTH),
        approve_only(ApproveScope::Contexts(vec![CTX.into()])),
    ] {
        let w = world(AdminScope::Context, with_rights(&[])).await;
        let y = did_of_context(&w, "https://second.example/").await;
        name(&w, &who).await;
        approvals(&w, vec![approver()]).await;
        let (doc, vm) = with_callers_key(&w, &y).await;
        let first = held("update", update_document(&w, &y, &doc).await);
        let answer = done("approval", approve(&w, APPROVER, &first).await);
        assert_eq!(answer["status"], "granted", "{answer}");

        // Another document, or another DID, is another change.
        let mut other = doc.clone();
        other["alsoKnownAs"] = json!(["https://other.example/"]);
        held("another document", update_document(&w, &y, &other).await);
        // And what no approval is asked for has none.
        let rotation = json!({ "did": y });
        refused(
            "rotation",
            as_caller(&w, t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, rotation).await,
            "key-mint",
        );

        done("the change shown", update_document(&w, &y, &doc).await);
        assert!(document_of(&w, &y).await.to_string().contains(&vm));
        held("a second time", update_document(&w, &y, &doc).await);
    }
}

/// Who confers what a change needs.
#[tokio::test]
async fn an_approver_confers_what_it_holds() {
    let w = world(AdminScope::Context, with_rights(&[])).await;
    let y = did_of_context(&w, "https://second.example/").await;
    let service = with_a_service(&w, &y, 1).await;
    let (key, _) = with_callers_key(&w, &y).await;

    // No approver set up, or an empty set: refused.
    let update = || update_document(&w, &y, &service);
    refused("no policy", update().await, "key-mint");
    approvals(&w, vec![]).await;
    let (status, body) = update().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    approvals(&w, vec![approver()]).await;
    name(&w, &administrator_with(MINT)).await;
    nobody_may("a key", update_document(&w, &y, &key).await);
    held("no key", update().await);
    name(&w, &administrator_with(&[Capability::KeyExport])).await;
    nobody_may("neither right whole", update().await);
    let mut elsewhere = administrator_with(BOTH);
    elsewhere.allowed_contexts = vec!["filler".into()];
    name(&w, &elsewhere).await;
    nobody_may("another context", update().await);
    name(
        &w,
        &approve_only(ApproveScope::Contexts(vec!["filler".into()])),
    )
    .await;
    nobody_may("another scope", update().await);

    // The rights are asked again when the approval is used.
    name(&w, &administrator_with(BOTH)).await;
    let first = held("a key", update_document(&w, &y, &key).await);
    done("approval", approve(&w, APPROVER, &first).await);
    name(&w, &administrator_with(MINT)).await;
    let (status, body) = update_document(&w, &y, &key).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

/// The caller confers nothing on itself, though the rule lets it approve, and
/// neither does an entry it could write.
#[tokio::test]
async fn a_caller_confers_nothing_on_itself() {
    let mut me = with_rights(&[]);
    me.approve_scope = ApproveScope::All;
    let w = world(AdminScope::Context, me).await;
    let y = did_of_context(&w, "https://second.example/").await;
    let service = with_a_service(&w, &y, 1).await;
    approvals(&w, vec![caller()]).await;
    nobody_may("itself", update_document(&w, &y, &service).await);

    // Nor an entry it could write, its own approve scope covering that one's,
    approvals(&w, vec![caller(), approver()]).await;
    let scope = ApproveScope::Contexts(vec![CTX.into()]);
    let mut theirs = approve_only(scope);
    theirs.allowed_contexts = vec![CTX.into()];
    name(&w, &theirs).await;
    nobody_may("its to write", update_document(&w, &y, &service).await);
    // nor one it made, which it could not write now.
    name(&w, &with_rights(&[])).await;
    held("not its own", update_document(&w, &y, &service).await);
    theirs.created_by = caller();
    name(&w, &theirs).await;
    nobody_may("made by it", update_document(&w, &y, &service).await);
}

/// A narrowed administrator gives nobody approve authority it lacks, on a new
/// entry or on one that exists, its own included.
#[tokio::test]
async fn a_narrowed_administrator_gives_no_approve_scope() {
    let w = world(AdminScope::Context, with_rights(&[])).await;
    let y = did_of_context(&w, "https://second.example/").await;
    let service = with_a_service(&w, &y, 1).await;
    approvals(&w, vec![caller(), approver()]).await;
    let entry = |subject: &str, role: &str, capabilities: Value| {
        json!({ "entry": {
            "subject": subject, "role": role,
            "act": { "scope": "contexts", "contexts": [CTX] }, "keys": { "scope": "all" },
            "purposes": { "scope": "any" }, "capabilities": capabilities,
            "approve": { "scope": "contexts", "contexts": [CTX] },
            "approveCapabilities": { "scope": "ceiling" },
        } })
    };
    let ceiling = json!({ "scope": "ceiling" });
    let device = entry(&approver(), "monitor", ceiling.clone());
    let ask = |payload: Value| as_caller(&w, t::TASK_ACL_GRANT_0_3, payload);
    for (what, payload) in [
        ("a new entry", device.clone()),
        ("its own entry", entry(&caller(), "admin", ceiling)),
    ] {
        let (status, body) = ask(payload).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
    }
    let subject = approver();
    let stored = || get_acl_entry(&w.ctx.acl_ks, &subject);
    assert!(stored().await.unwrap().is_none());
    let plain = AclEntry::new(approver(), Role::Monitor, "test").with_contexts(vec![CTX.into()]);
    name(&w, &plain).await;
    let (status, body) = ask(device.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wider: {body}");
    assert!(body.to_string().contains("VTI-ACL-042"), "{body}");
    assert_eq!(
        stored().await.unwrap().unwrap().approve_scope,
        ApproveScope::None
    );
    nobody_may("nobody", update_document(&w, &y, &service).await);
    // One that holds the rights gives it.
    hold(&w, BOTH).await;
    done("a grant", ask(device).await);
    hold(&w, &[]).await;
    assert_eq!(
        get_acl_entry(&w.ctx.acl_ks, &caller())
            .await
            .unwrap()
            .unwrap()
            .approve_scope,
        ApproveScope::None
    );
}

const SECOND: u8 = 0x62;
const THIRD: u8 = 0x63;

fn did_of(seed: u8) -> String {
    did_for_seed(seed).0
}

/// `did`'s document changed to `doc` as the entry of `seed`, over HTTPS or TSP.
async fn update_as(w: &World, seed: u8, tsp: bool, did: &str, doc: &Value) -> (StatusCode, Value) {
    let who = did_of(seed);
    let payload = json!({ "did": did, "document": doc });
    if tsp {
        return over_tsp_as(w, seed, t::TASK_WEBVH_DIDS_UPDATE_1_5, payload).await;
    }
    let mut ask =
        serde_json::from_value(unsigned(w, t::TASK_WEBVH_DIDS_UPDATE_1_5, &who, payload)).unwrap();
    sign_as_for(seed, "authentication", &mut ask);
    let token = w.ctx.mint_token(&who, "admin", vec![CTX.into()]).await;
    post(w, Some(&token), &serde_json::to_value(&ask).unwrap()).await
}

/// A task as the entry of `seed`, over TSP.
async fn over_tsp_as(w: &World, seed: u8, type_uri: &str, payload: Value) -> (StatusCode, Value) {
    let who = did_of(seed);
    let mut ask = serde_json::from_value(unsigned(w, type_uri, &who, payload)).unwrap();
    sign_as_for(seed, "authentication", &mut ask);
    let framed = vta_sdk::tsp_binding::wrap_envelope(&serde_json::to_vec(&ask).unwrap());
    let reply =
        vta_service::messaging::tsp_inbound::dispatch_one(&w.ctx.state, &framed, &who).await;
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    let reply = reply["document"].clone();
    let status = match (
        reply["payload"]["code"].as_str(),
        reply["payload"]["details"]["reason"].as_str(),
    ) {
        (None, _) => StatusCode::OK,
        (_, Some("auth:consent_required")) => StatusCode::UNPROCESSABLE_ENTITY,
        (Some("permissionDenied"), _) => StatusCode::FORBIDDEN,
        (Some(other), _) => panic!("{other}: {reply}"),
    };
    (status, reply)
}

/// An administrator's entry for `seed`, made by `by` at `at`, which the caller
/// could not write: it may sign, and the caller may not.
fn made_by(seed: u8, by: &str, at: u64) -> AclEntry {
    let mut entry = with_rights(&[Capability::Sign]);
    entry.did = did_of(seed);
    entry.created_by = by.into();
    entry.created_at = at;
    entry
}

/// The caller's entry: it may approve in [`CTX`], or everywhere for an
/// administrator of the whole VTA, and has no right to a change.
fn approving(all: bool, by: &str) -> AclEntry {
    let mut me = with_rights(&[]);
    me.approve_scope = ApproveScope::Contexts(vec![CTX.into()]);
    if all {
        me.allowed_contexts = vec![];
        me.approve_scope = ApproveScope::All;
    }
    me.created_by = by.into();
    me.created_at = 100;
    me
}

/// An approver with approve authority alone decides for somebody else: its
/// entry and the requester's have no link of one making the other.
#[tokio::test]
async fn an_approver_without_the_rights_is_independent_of_the_requester() {
    for own in [false, true] {
        let mut w = world(AdminScope::Context, approving(own, "test")).await;
        let y = match own {
            true => own_did_of(&mut w).await,
            false => did_of_context(&w, "https://second.example/").await,
        };
        approvals(&w, vec![caller()]).await;
        let (doc, vm) = with_callers_key(&w, &y).await;

        // It gives a second DID an entry, which asks.
        let grant = json!({ "entry": {
            "subject": did_of(SECOND), "role": "admin",
            "act": { "scope": "contexts", "contexts": [CTX] }, "keys": { "scope": "all" },
            "purposes": { "scope": "any" },
            "capabilities": { "scope": "listed", "grants": [{ "capability": "room-present" }] },
            "approve": { "scope": "none" }, "approveCapabilities": { "scope": "none" },
        } });
        done("grant", as_caller(&w, t::TASK_ACL_GRANT_0_3, grant).await);
        for tsp in [false, true] {
            nobody_may("granted", update_as(&w, SECOND, tsp, &y, &doc).await);
        }

        let me = caller();
        let (second, third) = (did_of(SECOND), did_of(THIRD));
        let stored = async |entries: &[AclEntry]| {
            for did in [&second, &third] {
                delete_acl_entry(&w.ctx.acl_ks, did).await.unwrap();
            }
            for entry in entries {
                name(&w, entry).await;
            }
        };
        let refused_of = async |what: &str, entries: &[AclEntry]| {
            stored(entries).await;
            for tsp in [false, true] {
                nobody_may(what, update_as(&w, SECOND, tsp, &y, &doc).await);
            }
        };
        let plain = approving(own, "test");
        refused_of("made by it", &[plain.clone(), made_by(SECOND, &me, 200)]).await;
        // One it could write, whoever made it.
        let mut writable = with_rights(&[]);
        writable.did = second.clone();
        refused_of("its to write", &[plain.clone(), writable]).await;
        // Over a third entry: in between, between and moved since, gone, made
        // again, and above both.
        let from_second = made_by(SECOND, &third, 300);
        let above = made_by(THIRD, "test", 50);
        refused_of(
            "over another",
            &[plain.clone(), made_by(THIRD, &me, 200), from_second.clone()],
        )
        .await;
        refused_of("a maker gone", &[plain.clone(), from_second.clone()]).await;
        refused_of(
            "a maker made again",
            &[
                plain.clone(),
                made_by(THIRD, "test", 400),
                from_second.clone(),
            ],
        )
        .await;
        refused_of(
            "one maker of both",
            &[approving(own, &third), above.clone(), from_second.clone()],
        )
        .await;
        refused_of(
            "each the other's",
            &[approving(own, &second), made_by(SECOND, &me, 100)],
        )
        .await;
        w.ctx
            .acl_ks
            .insert("moved-to:did:key:zBefore", &json!({ "to": me, "at": 250 }))
            .await
            .unwrap();
        refused_of(
            "made by it under another DID",
            &[plain.clone(), made_by(SECOND, "did:key:zBefore", 200)],
        )
        .await;

        // A maker of both that holds the rights could make the change itself.
        let mut holder = above;
        holder.capabilities = vec![];
        if own {
            holder.allowed_contexts = vec![];
        }
        let both = [approving(own, &third), holder, from_second];
        for (entries, tsp) in [
            (&[plain, made_by(SECOND, "test", 200)][..], false),
            (&both[..], true),
        ] {
            stored(entries).await;
            let first = held("another's", update_as(&w, SECOND, tsp, &y, &doc).await);
            let mut service = with_a_service(&w, &y, 1).await;
            service["alsoKnownAs"] = json!([format!("https://{tsp}.example/")]);
            held("another", update_as(&w, SECOND, tsp, &y, &service).await);
            let answer = done(
                "approval",
                approve(&w, super::signing_as_another_subject::CALLER, &first).await,
            );
            assert_eq!(answer["status"], "granted", "{answer}");
            if tsp {
                // Asked again when it is used.
                name(&w, &made_by(SECOND, &me, 200)).await;
                let (status, body) = update_as(&w, SECOND, tsp, &y, &doc).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            } else {
                assert!(!document_of(&w, &y).await.to_string().contains(&vm));
                done("the change", update_as(&w, SECOND, tsp, &y, &doc).await);
                assert!(document_of(&w, &y).await.to_string().contains(&vm));
            }
        }
    }
}

const ROOT: u8 = 0x65;

/// A task as the entry of `seed`, over HTTPS.
async fn task_as(w: &World, seed: u8, type_uri: &str, payload: Value) -> (StatusCode, Value) {
    let who = did_of(seed);
    let entry = get_acl_entry(&w.ctx.acl_ks, &who).await.unwrap().unwrap();
    let mut ask = serde_json::from_value(unsigned(w, type_uri, &who, payload)).unwrap();
    sign_as_for(seed, "authentication", &mut ask);
    let token = w
        .ctx
        .mint_token(&who, "admin", entry.allowed_contexts)
        .await;
    post(w, Some(&token), &serde_json::to_value(&ask).unwrap()).await
}

/// `by` gives the agent [`SECOND`] and the phone [`APPROVER`] their entries.
async fn agent_and_phone(w: &World, by: u8, approves: Value) {
    let entry = |subject: String, role: &str, capabilities: Value, approve: Value| {
        json!({ "entry": {
            "subject": subject, "role": role,
            "act": { "scope": "contexts", "contexts": [CTX] }, "keys": { "scope": "all" },
            "purposes": { "scope": "any" }, "capabilities": capabilities, "approve": approve,
            "approveCapabilities": { "scope": "ceiling" },
        } })
    };
    let few = json!({ "scope": "listed", "grants": [{ "capability": "room-present" }] });
    let agent = entry(did_of(SECOND), "admin", few, json!({ "scope": "none" }));
    let phone = entry(
        approver(),
        "monitor",
        json!({ "scope": "ceiling" }),
        approves,
    );
    for grant in [agent, phone] {
        done("grant", task_as(w, by, t::TASK_ACL_GRANT_0_3, grant).await);
    }
}

fn there() -> Value {
    json!({ "scope": "contexts", "contexts": [CTX] })
}

/// [`ROOT`] removes `seed` and takes on what it wrote.
async fn removed(w: &World, seed: u8) {
    let removal = json!({ "subject": did_of(seed), "revocation": {
        "kind": "entry", "disposition": { "kind": "adopt", "adopter": did_of(ROOT) } } });
    let answer = task_as(w, ROOT, t::TASK_ACL_REVOKE_0_4, removal).await;
    done("removal", answer);
}

/// Two administrators of the whole VTA, [`THIRD`] and [`ROOT`], and a DID whose
/// changes the phone approves.
async fn two_administrators() -> (World, String, Value) {
    let w = world(AdminScope::Context, admin()).await;
    let y = did_of_context(&w, "https://second.example/").await;
    for seed in [THIRD, ROOT] {
        name(&w, &AclEntry::new(did_of(seed), Role::Admin, "test")).await;
    }
    approvals(&w, vec![approver()]).await;
    let (doc, _) = with_callers_key(&w, &y).await;
    (w, y, doc)
}

/// `by`'s own update of `seed`'s entry that states all it may do, less `leave`.
async fn vouch(w: &World, by: u8, did: &str, leave: Option<&str>) -> (StatusCode, Value) {
    let mut stated = as_it_stands(w, by, did).await;
    if let Some(leave) = leave {
        stated.as_object_mut().unwrap().remove(leave);
    }
    task_as(w, by, t::TASK_ACL_UPDATE_0_3, stated).await
}

/// What vouches for the entry of `did`, as `by` is shown it.
async fn as_it_stands(w: &World, by: u8, did: &str) -> Value {
    let show = json!({ "subject": did });
    let shown = done("show", task_as(w, by, t::TASK_ACL_SHOW_0_3, show).await);
    vta_cli_common::commands::acl::vouch_payload(&shown["entry"], Some("still ours")).unwrap()
}

/// The agent asks, the administrator that made its entry and the phone's is
/// removed, another one that holds the rights vouches for both, and the phone
/// approves.
#[tokio::test]
async fn an_approval_after_the_maker_was_removed_and_another_vouched() {
    let (w, y, doc) = two_administrators().await;
    agent_and_phone(&w, THIRD, there()).await;
    let ask = async || update_as(&w, SECOND, false, &y, &doc).await;
    held("made by one of them", ask().await);
    removed(&w, THIRD).await;
    let (status, body) = ask().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string().contains("--vouch"),
        "how to repair: {body}"
    );
    let both = [did_of(SECOND), approver()];

    // An update that states a part of what the entry may do vouches for nothing.
    for leave in ["act", "keys", "capabilities", "approve", "purposes"] {
        for did in &both {
            done(leave, vouch(&w, ROOT, did, Some(leave)).await);
        }
        assert_eq!(ask().await.0, StatusCode::FORBIDDEN, "without {leave}");
    }
    // Nor does one by an administrator without both rights, also once it has them.
    let root = |rights: &[Capability]| {
        AclEntry::new(did_of(ROOT), Role::Admin, "test").with_capabilities(rights.to_vec())
    };
    let set_rights = async |rights: &[Capability]| {
        let mut entry = root(rights);
        let stored = get_acl_entry(&w.ctx.acl_ks, &entry.did)
            .await
            .unwrap()
            .unwrap();
        entry.entry_id = stored.entry_id;
        name(&w, &entry).await;
    };
    // Every right but one: what it vouches for is within its own.
    let but = |left: Capability| -> Vec<Capability> {
        vti_common::acl::derived_capabilities_for_role(&Role::Admin)
            .into_iter()
            .filter(|c| *c != left)
            .collect()
    };
    for left in [Capability::KeyExport, Capability::KeyMint] {
        set_rights(&but(left)).await;
        for did in &both {
            vouch(&w, ROOT, did, None).await;
        }
        set_rights(&[]).await;
        assert_eq!(ask().await.0, StatusCode::FORBIDDEN, "without {left:?}");
    }
    // Both entries, and not one of them.
    done("vouch", vouch(&w, ROOT, &both[0], None).await);
    assert_eq!(ask().await.0, StatusCode::FORBIDDEN, "one of the two");
    let phone = as_it_stands(&w, ROOT, &both[1]).await;
    let over = over_tsp_as(&w, ROOT, t::TASK_ACL_UPDATE_0_3, phone).await;
    done("vouch, over TSP", over);
    held("vouched for", ask().await);

    // It counts while the one that vouched holds the rights.
    set_rights(&but(Capability::KeyExport)).await;
    assert_eq!(ask().await.0, StatusCode::FORBIDDEN, "it lost a right");
    set_rights(&[]).await;
    // And while what the entry may do is what was vouched for.
    let agent = get_acl_entry(&w.ctx.acl_ks, &both[0])
        .await
        .unwrap()
        .unwrap();
    let mut wider = agent.clone();
    wider.approve_scope = ApproveScope::Contexts(vec![CTX.into()]);
    name(&w, &wider).await;
    assert_eq!(ask().await.0, StatusCode::FORBIDDEN, "it may do more");
    name(&w, &agent).await;

    let again = held("as vouched for", ask().await);
    done("approval", approve(&w, APPROVER, &again).await);
    for tsp in [true, false] {
        let answer = update_as(&w, SECOND, tsp, &y, &doc).await;
        match tsp {
            true => drop(done("the change, over TSP", answer)),
            // It was approved once.
            false => drop(held("another change", answer)),
        }
    }
    let rows = w.ctx.state.audit_ks.prefix_iter_raw("log:").await.unwrap();
    let recorded = |did: &str| {
        rows.iter()
            .filter_map(|(_, row)| serde_json::from_slice::<Value>(row).ok())
            .filter(|r| r["action"] == "acl.vouch" && r["resource"] == did)
            .all(|r| r["actor"] == did_of(ROOT).as_str())
            && rows.iter().any(|(_, row)| {
                let row = String::from_utf8_lossy(row);
                row.contains("acl.vouch") && row.contains(did)
            })
    };
    assert!(both.iter().all(|did| recorded(did)), "in the audit log");
}

/// A maker that is still there stays one, whoever vouches for the entry.
#[tokio::test]
async fn nobody_vouches_a_maker_away_that_is_there() {
    let mut me = with_rights(&[]);
    me.approve_scope = ApproveScope::Contexts(vec![CTX.into()]);
    let w = world(AdminScope::Context, me).await;
    let y = did_of_context(&w, "https://second.example/").await;
    name(&w, &AclEntry::new(did_of(ROOT), Role::Admin, "test")).await;
    approvals(&w, vec![caller()]).await;
    let (doc, _) = with_callers_key(&w, &y).await;
    let me = super::signing_as_another_subject::CALLER;
    for (seed, approve) in [(SECOND, json!({ "scope": "none" })), (THIRD, there())] {
        let grant = json!({ "entry": {
            "subject": did_of(seed), "role": "admin",
            "act": { "scope": "contexts", "contexts": [CTX] }, "keys": { "scope": "all" },
            "purposes": { "scope": "any" },
            "capabilities": { "scope": "listed", "grants": [{ "capability": "room-present" }] },
            "approve": approve, "approveCapabilities": { "scope": "ceiling" },
        } });
        done("grant", task_as(&w, me, t::TASK_ACL_GRANT_0_3, grant).await);
    }
    // It can then not write the requester's entry.
    let role = json!({ "subject": caller(), "fromRole": "admin", "toRole": "application" });
    let changed = task_as(&w, THIRD, t::TASK_ACL_CHANGE_ROLE_0_3, role).await;
    done("role", changed);
    for vouched in [false, true] {
        if vouched {
            for did in [did_of(SECOND), caller()] {
                done("vouch", vouch(&w, ROOT, &did, None).await);
            }
        }
        for tsp in [false, true] {
            let (status, body) = update_as(&w, SECOND, tsp, &y, &doc).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "vouched {vouched}: {body}");
        }
    }
}

/// For this VTA's own DID it takes an administrator of the whole VTA that is not
/// narrowed.
#[tokio::test]
async fn vouching_counts_for_this_vtas_own_did_from_an_administrator_of_all_of_it() {
    const OF_CONTEXT: u8 = 0x66;
    let mut w = world(AdminScope::Context, admin()).await;
    let own = own_did_of(&mut w).await;
    for seed in [THIRD, ROOT] {
        name(&w, &AclEntry::new(did_of(seed), Role::Admin, "test")).await;
    }
    let mut of_context = AclEntry::new(did_of(OF_CONTEXT), Role::Admin, "test");
    of_context.allowed_contexts = vec![CTX.into()];
    name(&w, &of_context).await;
    approvals(&w, vec![approver()]).await;
    let (doc, _) = with_callers_key(&w, &own).await;
    agent_and_phone(&w, THIRD, json!({ "scope": "all" })).await;
    let ask = async || update_as(&w, SECOND, false, &own, &doc).await;
    held("made by one of them", ask().await);
    removed(&w, THIRD).await;
    nobody_may("its maker is gone", ask().await);
    done("the phone's", vouch(&w, ROOT, &approver(), None).await);
    let agent = did_of(SECOND);
    done("the agent's", vouch(&w, OF_CONTEXT, &agent, None).await);
    nobody_may("by one of the context", ask().await);
    // Narrowed, though it holds both rights.
    let root = get_acl_entry(&w.ctx.acl_ks, &did_of(ROOT))
        .await
        .unwrap()
        .unwrap();
    let mut expires = root.clone();
    expires.expires_at = Some(vti_common::auth::session::now_epoch() + 3600);
    done("the agent's", vouch(&w, ROOT, &agent, None).await);
    name(&w, &expires).await;
    nobody_may("by a narrowed one", ask().await);
    name(&w, &root).await;
    let asked = held("by one of all of it", ask().await);
    done("approval", approve(&w, APPROVER, &asked).await);
    done("the change", ask().await);
}

/// Nobody vouches for its own entry, nor for one it could not write.
#[tokio::test]
async fn nobody_vouches_for_itself_or_above_itself() {
    let (w, _, _) = two_administrators().await;
    agent_and_phone(&w, THIRD, there()).await;
    let vouched = async |did: &str| {
        let entry = get_acl_entry(&w.ctx.acl_ks, did).await.unwrap().unwrap();
        entry.vouched.is_some()
    };
    let own = did_of(ROOT);
    let (status, body) = vouch(&w, ROOT, &own, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!vouched(&own).await);
    // Of the context alone, with both rights.
    let mut second = AclEntry::new(did_of(SECOND), Role::Admin, "test");
    second.allowed_contexts = vec![CTX.into()];
    name(&w, &second).await;
    let above = did_of(THIRD);
    let whole = json!({
        "subject": above, "act": { "scope": "all" }, "keys": { "scope": "all" },
        "capabilities": { "scope": "ceiling" }, "approve": { "scope": "none" },
        "purposes": { "scope": "any" },
    });
    let (status, body) = task_as(&w, SECOND, t::TASK_ACL_UPDATE_0_3, whole).await;
    assert!(!status.is_success(), "{body}");
    assert!(!vouched(&above).await);
    done("vouch", vouch(&w, SECOND, &approver(), None).await);
    assert!(vouched(&approver()).await);
}

/// The administrator named as the adopter of what a removed one made stands for
/// no maker: whoever removes that one names it.
#[tokio::test]
async fn an_adopter_stands_for_no_maker() {
    let adopt = |seed: u8| {
        json!({ "subject": did_of(seed), "revocation": {
            "kind": "entry", "disposition": { "kind": "adopt", "adopter": did_of(ROOT) } } })
    };
    let (w, y, doc) = two_administrators().await;
    agent_and_phone(&w, THIRD, there()).await;
    let ask = async || update_as(&w, SECOND, false, &y, &doc).await;
    let first = held("before", ask().await);
    let removal = task_as(&w, ROOT, t::TASK_ACL_REVOKE_0_4, adopt(THIRD)).await;
    done("removal", removal);
    approve(&w, APPROVER, &first).await;
    let (status, body) = ask().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the one approved: {body}");
    let (status, body) = ask().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("--vouch"), "{body}");

    // The caller may approve and has no right to a change, and neither has the
    // one it makes, which makes the requester and goes.
    let mut me = with_rights(&[]);
    me.approve_scope = ApproveScope::Contexts(vec![CTX.into()]);
    let w = world(AdminScope::Context, me).await;
    let y = did_of_context(&w, "https://second.example/").await;
    name(&w, &AclEntry::new(did_of(ROOT), Role::Admin, "test")).await;
    approvals(&w, vec![caller()]).await;
    let (doc, _) = with_callers_key(&w, &y).await;
    let there = json!({ "scope": "contexts", "contexts": [CTX] });
    let grant = async |by: u8, seed: u8, approve: Value| {
        let ceiling = if approve["scope"] == "none" {
            "none"
        } else {
            "ceiling"
        };
        let entry = json!({ "entry": {
            "subject": did_of(seed), "role": "admin",
            "act": { "scope": "contexts", "contexts": [CTX] }, "keys": { "scope": "all" },
            "purposes": { "scope": "any" },
            "capabilities": { "scope": "listed", "grants": [{ "capability": "room-present" }] },
            "approve": approve, "approveCapabilities": { "scope": ceiling },
        } });
        done("grant", task_as(&w, by, t::TASK_ACL_GRANT_0_3, entry).await);
    };
    let me = super::signing_as_another_subject::CALLER;
    grant(me, THIRD, there.clone()).await;
    // The caller can then not write the requester's entry.
    let role = json!({ "subject": caller(), "fromRole": "admin", "toRole": "application" });
    let changed = task_as(&w, THIRD, t::TASK_ACL_CHANGE_ROLE_0_3, role).await;
    done("role", changed);
    grant(THIRD, SECOND, json!({ "scope": "none" })).await;
    grant(THIRD, APPROVER, there).await;
    for gone in [false, true] {
        if gone {
            let removal = task_as(&w, APPROVER, t::TASK_ACL_REVOKE_0_4, adopt(THIRD)).await;
            done("removal", removal);
        }
        let (status, body) = update_as(&w, SECOND, false, &y, &doc).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "gone: {gone}: {body}");
    }
}

// ─── a DID that is made ──────────────────────────────────────────────────────

/// A DID made in `context` at `url`, with `more` in the request.
async fn create(w: &World, context: &str, url: &str, more: Value) -> (StatusCode, Value) {
    let mut payload = json!({ "contextId": context, "url": url, "setPrimary": true });
    payload
        .as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    as_caller(w, t::TASK_WEBVH_DIDS_CREATE_1_2, payload).await
}

/// A document for a new DID that lists the caller's key.
fn new_document() -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"], "id": "{DID}",
        "verificationMethod": [{ "id": "{DID}#mine", "type": "Multikey", "controller": "{DID}",
            "publicKeyMultibase": caller().strip_prefix("did:key:").unwrap() }],
        "authentication": ["{DID}#mine"], "assertionMethod": ["{DID}#mine"],
    })
}

async fn context_did(w: &World, id: &str) -> Option<String> {
    vta_service::contexts::get_context(&w.ctx.contexts_ks, id)
        .await
        .unwrap()
        .unwrap()
        .did
}

/// A DID made with a key of the caller's needs what a document that takes one
/// in needs; one made with this VTA's keys needs `key-mint`.
#[tokio::test]
async fn a_did_made_with_the_callers_key_needs_the_rights_for_it() {
    let w = world(AdminScope::Context, with_rights(MINT)).await;
    let key = done("import", import(&w).await);
    let key = key["key"]["keyId"].as_str().unwrap().to_string();
    let with_key = [
        ("a document", json!({ "didDocument": new_document() })),
        ("a log", json!({ "didLog": "{}" })),
        ("an imported key", json!({ "signingKeyId": key })),
        (
            "not the context's",
            json!({ "didDocument": new_document(), "setPrimary": false }),
        ),
    ];
    let before = context_did(&w, CTX).await;
    for (n, (what, more)) in with_key.iter().enumerate() {
        let url = format!("https://made{n}.example/");
        let answer = create(&w, CTX, &url, more.clone()).await;
        refused(what, answer, "key-export");
    }
    assert_eq!(context_did(&w, CTX).await, before);
    let own_keys = create(&w, CTX, "https://plain.example/", json!({})).await;
    done("with this VTA's keys", own_keys);
    assert_ne!(context_did(&w, CTX).await, before);

    hold(&w, BOTH).await;
    for (n, (what, more)) in with_key.iter().enumerate() {
        let url = format!("https://made{n}.example/");
        let answer = create(&w, CTX, &url, more.clone()).await;
        if *what == "a log" {
            assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{}", answer.1);
        } else {
            done(what, answer);
        }
    }
}

/// The keys of an integration go to its holder, so a context that gets its DID
/// acts under a key used outside this VTA.
#[tokio::test]
async fn a_context_gets_an_integrations_did_with_the_rights_for_a_key() {
    use vta_sdk::provision_integration::{
        BootstrapAsk, BootstrapRequest, DidTemplateRef, TemplateBootstrapAsk,
    };
    let w = world(AdminScope::Context, with_rights(MINT)).await;
    let mut template =
        serde_json::to_value(vta_sdk::did_templates::load_embedded("vta-admin").unwrap()).unwrap();
    template["name"] = json!("headless");
    hold(&w, BOTH).await;
    let stored = json!({ "contextId": CTX, "template": template });
    done(
        "template",
        as_caller(&w, t::TASK_DID_TEMPLATES_CREATE_3_1, stored).await,
    );
    let mut bare = vta_service::contexts::get_context(&w.ctx.contexts_ks, CTX)
        .await
        .unwrap()
        .unwrap();
    bare.did = None;
    vta_service::contexts::store_context(&w.ctx.contexts_ks, &bare)
        .await
        .unwrap();
    let ask = async |nonce: u8| {
        let ask = BootstrapAsk::TemplateBootstrap(TemplateBootstrapAsk {
            context_hint: Some(CTX.into()),
            template: DidTemplateRef {
                name: "headless".into(),
                vars: Default::default(),
            },
            admin_template: None,
            note: None,
        });
        let request = BootstrapRequest::sign(
            &[0x64; 32],
            &did_of(0x64),
            [nonce; 16],
            std::time::Duration::from_secs(600),
            None,
            ask,
        )
        .await
        .unwrap();
        let payload = json!({
            "request": serde_json::to_value(&request).unwrap(), "context": CTX,
        });
        as_caller(&w, t::TASK_PROVISION_INTEGRATION_0_3, payload).await
    };
    hold(&w, &[Capability::KeyExport]).await;
    refused("key-export alone", ask(1).await, "key-mint");
    assert_eq!(context_did(&w, CTX).await, None);
    name(&w, &admin()).await;
    let answer = done("not narrowed", ask(2).await);
    assert_eq!(
        context_did(&w, CTX).await.as_deref(),
        answer["summary"]["integrationDid"].as_str()
    );
}

/// A key or a use of one that a template's variables name is the caller's, also
/// in a template this VTA comes with.
#[tokio::test]
async fn a_did_from_a_template_takes_in_a_callers_key_with_the_rights_for_it() {
    let w = world(AdminScope::Context, with_rights(MINT)).await;
    let key = caller().strip_prefix("did:key:").unwrap().to_string();
    let method = format!("{}#{key}", caller());
    let templated = |more: Value| {
        let mut vars = json!({
            "URL": "https://mediator.example/", "WS_URL": "wss://mediator.example/ws",
        });
        vars.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        json!({ "template": "didcomm-mediator", "templateVars": vars })
    };
    let named = [
        json!({ "AUTH_P256": method }),
        json!({ "ASSERTION_P256": method }),
        json!({ "KEYAGREEMENT_P256": method }),
    ];
    let before = context_did(&w, CTX).await;
    for more in &named {
        let answer = create(
            &w,
            CTX,
            "https://mediator.example/",
            templated(more.clone()),
        )
        .await;
        refused(&more.to_string(), answer, "key-export");
    }
    assert_eq!(context_did(&w, CTX).await, before);
    // Of the new DID's own keys, as ever.
    for (n, more) in [json!({}), json!({ "AUTH_P256": "{DID}#key-0" })]
        .into_iter()
        .enumerate()
    {
        let url = format!("https://mediator{n}.example/");
        done("its own", create(&w, CTX, &url, templated(more)).await);
    }
    hold(&w, BOTH).await;
    for (n, more) in named.into_iter().enumerate() {
        let url = format!("https://named{n}.example/");
        let made = done("both", create(&w, CTX, &url, templated(more)).await);
        assert!(made["didDocument"].to_string().contains(&method), "{made}");
    }

    // A did:webs lists the keys of its key state and no other.
    a_webs_host(&w).await;
    for (more, refusal) in [
        (json!({}), false),
        (json!({ "AUTH_P256": method }), true),
        (json!({ "ASSERTION_P256": method }), true),
    ] {
        let mut ask = templated(more);
        ask["contextId"] = json!(CTX);
        ask["serverId"] = json!("host");
        ask["didClass"] = json!("service");
        let (status, body) = as_caller(&w, t::TASK_VTA_WEBS_DIDS_CREATE_0_2, ask).await;
        assert!(!status.is_success(), "the host does not exist: {body}");
        let not_listed = body.to_string().contains("templateNotRepresentable");
        assert_eq!(not_listed, refusal, "{body}");
    }
}

/// did:webs on, with a host that is registered and never answers.
async fn a_webs_host(w: &World) {
    let mut config = w.ctx.state.config.write().await;
    config.dids.webs_enabled = true;
    config.dids.webs_service_dids = true;
    drop(config);
    let stamp = "2026-07-14T00:00:00Z";
    let service = json!({ "t": "WebVHHosting", "s": "https://host.example" });
    let service = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        service.to_string(),
    );
    let key = caller().strip_prefix("did:key:").unwrap().to_string();
    let host = json!({ "id": "host", "did": format!("did:peer:2.V{key}.S{service}"), "createdAt": stamp,
                           "updatedAt": stamp });
    vta_service::webvh_store::store_server(
        &w.ctx.state.webvh_ks,
        &serde_json::from_value(host).unwrap(),
    )
    .await
    .unwrap();
}

/// Refused, as a change of this VTA's own DID.
fn own_refused(what: &str, (status, body): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
    let text = body.to_string();
    assert!(text.contains("This is the VTA's own DID"), "{what}: {body}");
}

/// The DID of the context this VTA records its identity under is given by who
/// may change this VTA's own DID, also while it has none.
#[tokio::test]
async fn this_vtas_own_context_gets_a_did_from_an_administrator_of_all_of_it() {
    const OWN: &str = "vta";
    for start in [true, false] {
        let mut w = world(AdminScope::Context, admin()).await;
        let store = &w.ctx.contexts_ks;
        let now = did_of_context(&w, "https://own.example/").await;
        if vta_service::contexts::get_context(store, OWN)
            .await
            .unwrap()
            .is_none()
        {
            vta_service::contexts::create_context(store, OWN, "VTA")
                .await
                .unwrap();
        }
        let mut record = vta_service::contexts::get_context(store, OWN)
            .await
            .unwrap()
            .unwrap();
        record.did = start.then_some(now);
        vta_service::contexts::store_context(store, &record)
            .await
            .unwrap();
        let before = record.did;

        a_webs_host(&w).await;
        for rights in [Some(BOTH), None] {
            let mut me = rights.map_or_else(admin, with_rights);
            me.allowed_contexts = vec![OWN.into()];
            name(&w, &me).await;
            w.token = w.ctx.mint_token(&caller(), "admin", vec![OWN.into()]).await;
            let made = create(&w, OWN, "https://mine.example/", json!({})).await;
            own_refused("a new DID", made);
            let webs = json!({ "contextId": OWN, "serverId": "host", "setPrimary": true });
            let made = as_caller(&w, t::TASK_VTA_WEBS_DIDS_CREATE_0_1, webs).await;
            own_refused("a did:webs", made);
            let to = json!({ "id": OWN, "did": Value::Null });
            let cleared = as_caller(&w, t::TASK_CONTEXTS_UPDATE_DID_1_2, to).await;
            own_refused("none", cleared);
            assert_eq!(context_did(&w, OWN).await, before);
        }
        w.token = w.ctx.mint_token(&caller(), "admin", vec![]).await;
        name(&w, &of_all(Some(BOTH))).await;
        let with_key = json!({ "didDocument": new_document() });
        let made = create(&w, OWN, "https://mine.example/", with_key.clone()).await;
        own_refused("with a key", made);
        done(
            "with this VTA's keys",
            create(&w, OWN, "https://mine.example/", json!({})).await,
        );
        name(&w, &of_all(None)).await;
        done(
            "not narrowed",
            create(&w, OWN, "https://other.example/", with_key).await,
        );
    }
}

// ─── this VTA's own DID ──────────────────────────────────────────────────────

/// Make a `did:webvh` kept in [`CTX`] the DID this VTA is configured with.
async fn own_did_of(w: &mut World) -> String {
    let own = did_of_context(w, "https://own.example/").await;
    w.ctx.state.config.write().await.vta_did = Some(own.clone());
    w.vta = own.clone();
    own
}

/// An administrator of the whole VTA with `rights`, or not narrowed.
fn of_all(rights: Option<&[Capability]>) -> AclEntry {
    let mut entry = rights.map_or_else(admin, with_rights);
    entry.allowed_contexts = Vec::new();
    entry
}

/// This VTA's own DID is changed by an administrator of the whole VTA, and
/// takes in a key of its own only from one that is not narrowed.
#[tokio::test]
async fn this_vtas_own_did_needs_an_administrator_of_all_of_it() {
    let mut w = world(AdminScope::Context, admin()).await;
    use_passkeys(&w).await;
    let other = did_of_context(&w, "https://second.example/").await;
    let own = own_did_of(&mut w).await;
    let did = json!({ "did": own });
    let a = SoftAuthenticator::new(0x33);
    let whole = json!({ "id": CTX, "force": true });
    let elsewhere = json!({ "id": CTX, "did": other });
    let before = document_of(&w, &own).await;
    let of_context = |what: &str, (status, body): (StatusCode, Value)| {
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert!(
            body.to_string()
                .contains("only an administrator of the whole VTA"),
            "{what}: {body}"
        );
    };
    let service = with_a_service(&w, &own, 1).await;
    let (listed, _) = with_callers_key(&w, &own).await;
    of_context("update", update_document(&w, &own, &service).await);
    of_context("update, a key", update_document(&w, &own, &listed).await);
    of_context("enrolment", enrol(&w, &own, &a).await);
    for (task, payload) in [
        (t::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0, &did),
        (t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, &did),
        (t::TASK_CONTEXTS_UPDATE_DID_1_2, &elsewhere),
        (t::TASK_CONTEXTS_DELETE_1_2, &whole),
    ] {
        of_context(task, as_caller(&w, task, payload.clone()).await);
    }
    assert_eq!(document_of(&w, &own).await, before);

    let mut expires = of_all(None);
    expires.expires_at = Some(vti_common::auth::session::now_epoch() + 3600);
    for (who, me) in [
        ("key-mint", of_all(Some(MINT))),
        ("both rights", of_all(Some(BOTH))),
        ("an expiry", expires),
    ] {
        name(&w, &me).await;
        let (listed, _) = with_callers_key(&w, &own).await;
        of_context(who, update_document(&w, &own, &listed).await);
        of_context(who, enrol(&w, &own, &a).await);
    }
    name(&w, &of_all(Some(&[]))).await;
    of_context("no right", update_document(&w, &own, &service).await);
    name(&w, &of_all(Some(MINT))).await;
    done("update", update_document(&w, &own, &service).await);
    name(&w, &of_all(None)).await;
    let (listed, vm) = with_callers_key(&w, &own).await;
    done("update, a key", update_document(&w, &own, &listed).await);
    assert!(document_of(&w, &own).await.to_string().contains(&vm));
}

/// Who confers a change to this VTA's own DID.
#[tokio::test]
async fn an_approver_of_this_vtas_own_did_could_make_the_change() {
    let mut w = world(AdminScope::Context, admin()).await;
    let own = own_did_of(&mut w).await;
    let service = with_a_service(&w, &own, 1).await;
    let (listed, _) = with_callers_key(&w, &own).await;
    approvals(&w, vec![approver()]).await;
    let mut unnarrowed = of_all(None);
    unnarrowed.did = approver();
    let mut minting = of_all(Some(MINT));
    minting.did = approver();
    for (who, service_too, key_too) in [
        (administrator_with(BOTH), false, false),
        (
            approve_only(ApproveScope::Contexts(vec![CTX.into()])),
            false,
            false,
        ),
        (minting, true, false),
        (unnarrowed, true, true),
        (approve_only(ApproveScope::All), true, true),
    ] {
        name(&w, &who).await;
        for (doc, may) in [(&service, service_too), (&listed, key_too)] {
            let answer = update_document(&w, &own, doc).await;
            match may {
                true => drop(held("may", answer)),
                false => nobody_may("may not", answer),
            }
        }
    }
    let first = held("a key", update_document(&w, &own, &listed).await);
    done("approval", approve(&w, APPROVER, &first).await);
    done("the change shown", update_document(&w, &own, &listed).await);
}

/// The private keys of this VTA's own DID are released to an administrator of
/// the whole VTA that is not narrowed, and other keys as before.
#[tokio::test]
async fn this_vtas_own_keys_are_released_to_an_administrator_not_narrowed() {
    let mut w = world(AdminScope::Context, admin()).await;
    let other = did_of_context(&w, "https://second.example/").await;
    let own = own_did_of(&mut w).await;
    let keys = [
        first_key(&w, &own).await,
        document_of(&w, &own).await["verificationMethod"][1]["id"]
            .as_str()
            .unwrap()
            .to_string(),
    ];
    let others = first_key(&w, &other).await;
    let mut expires = of_all(None);
    expires.expires_at = Some(vti_common::auth::session::now_epoch() + 3600);
    let mut one_key = of_all(None);
    one_key.allowed_keys = Some([keys[0].clone(), others.clone()].into());
    for (who, me) in [
        ("its context's", admin()),
        ("key-export", of_all(Some(BOTH))),
        ("an expiry", expires),
        ("one key", one_key),
    ] {
        name(&w, &me).await;
        for key in &keys {
            assert!(export(&w, key).await.is_err(), "{who}: {key}");
        }
        export(&w, &others).await.unwrap();
    }
    name(&w, &of_all(None)).await;
    for key in &keys {
        export(&w, key).await.unwrap();
    }
}

// ─── the root seed ───────────────────────────────────────────────────────────

/// Refused as [`backup_task`]s are: the caller's own entry is narrowed.
fn not_open(what: &str, reply: &Value) {
    assert!(
        reply.to_string().contains("not open to this caller"),
        "{what}: {reply}"
    );
}

/// The root seed makes the keys of the whole VTA, its own among them. Who is no
/// administrator of all of it, not narrowed, is told that it is not open to
/// them; who is, that nobody rotates it, and what to do. Over every transport,
/// with recovery words and without, and nothing changes.
#[tokio::test]
async fn the_root_seed_is_replaced_by_nobody() {
    use vta_sdk::protocols::seed_management::rotate::SEED_ROTATION_REFUSED;
    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                         abandon abandon abandon about";
    let w = world(AdminScope::Context, of_all(None)).await;
    let active = || vta_service::keys::seeds::get_active_seed_id(&w.ctx.state.keys_ks);
    let task = t::TASK_SEEDS_ROTATE_1_0;
    let first = active().await.unwrap();
    let mut expires = of_all(None);
    expires.expires_at = Some(vti_common::auth::session::now_epoch() + 3600);
    let mut named_keys = of_all(None);
    named_keys.allowed_keys = Some(["k".to_string()].into());
    for (who, me) in [
        ("the rights for a DID", of_all(Some(BOTH))),
        ("an expiry", expires),
        ("named keys", named_keys),
    ] {
        name(&w, &me).await;
        for ask in [json!({}), json!({ "mnemonic": WORDS })] {
            let (status, body) = as_caller(&w, task, ask.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
            not_open(who, &body);
            not_open(who, &over_tsp(&w, task, ask).await);
        }
        assert_eq!(active().await.unwrap(), first, "{who}");
    }

    name(&w, &of_all(None)).await;
    for ask in [json!({}), json!({ "mnemonic": WORDS })] {
        let (status, body) = as_caller(&w, task, ask.clone()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.to_string().contains(SEED_ROTATION_REFUSED), "{body}");
        let reply = over_tsp(&w, task, ask).await;
        assert!(reply.to_string().contains(SEED_ROTATION_REFUSED), "{reply}");
    }
    assert_eq!(active().await.unwrap(), first);
}

/// No approval stands in for the caller's own entry: under a rule that requires
/// one, none is asked for, and the caller is told that it may not.
#[tokio::test]
async fn an_approval_does_not_open_the_root_seed() {
    let w = world(AdminScope::Context, of_all(Some(BOTH))).await;
    let mut one_who_may = of_all(None).with_approve_scope(ApproveScope::All);
    one_who_may.did = approver();
    name(&w, &one_who_may).await;
    let task = t::TASK_SEEDS_ROTATE_1_0;
    approvals_of(&w, task, vec![approver()]).await;
    let active = || vta_service::keys::seeds::get_active_seed_id(&w.ctx.state.keys_ks);
    let first = active().await.unwrap();

    let (status, body) = as_caller(&w, task, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    not_open("asked", &body);
    assert_eq!(active().await.unwrap(), first);
}

/// A copy of the whole VTA is handed out for as long as its caller is one that
/// may have it.
#[tokio::test]
async fn a_backup_is_handed_out_to_an_administrator_not_narrowed() {
    let w = world(AdminScope::Context, of_all(None)).await;
    let (bundle, chunks) = export_backup(&w).await;
    let ask = json!({ "bundleId": bundle["bundleId"], "index": 0 });
    name(&w, &of_all(Some(BOTH))).await;
    let reply = over_tsp(&w, t::TASK_BACKUP_GET_CHUNK_1_0, ask.clone()).await;
    not_open("a chunk", &reply);
    name(&w, &of_all(None)).await;
    let again = backup_task(&w, t::TASK_BACKUP_GET_CHUNK_1_0, ask).await;
    assert_eq!(again["data"], chunks[0]["data"]);
}

// ─── an administrator with default rights ────────────────────────────────────

/// The first administrator, with the entry setup writes and nothing narrowed or
/// granted since, sets a VTA up, changes the keys of its DID in place, and backs
/// it up and restores it. Over the wire throughout, on that entry.
#[tokio::test]
async fn an_administrator_with_default_rights_sets_up_changes_keys_and_restores() {
    let first = AclEntry::new(caller(), Role::Admin, "cli:bootstrap-admin")
        .with_label(Some("admin".into()));
    let mut w = world(AdminScope::Context, first.clone()).await;
    use_passkeys(&w).await;

    // Setup.
    let ask = async |task: &str, payload: Value| done(task, as_caller(&w, task, payload).await);
    ask(
        t::TASK_CONTEXTS_CREATE_1_0,
        json!({ "id": "team", "name": "Team" }),
    )
    .await;
    let made = ask(
        t::TASK_WEBVH_DIDS_CREATE_1_2,
        json!({ "contextId": "team", "url": "https://team.example/" }),
    )
    .await;
    let team = made["did"].as_str().unwrap().to_string();
    ask(
        t::TASK_ACL_GRANT_0_3,
        json!({ "entry": {
            "subject": approver(), "role": "admin",
            "act": { "scope": "contexts", "contexts": ["team"] }, "keys": { "scope": "all" },
            "purposes": { "scope": "any" }, "capabilities": { "scope": "ceiling" },
            "approve": { "scope": "contexts", "contexts": ["team"] },
            "approveCapabilities": { "scope": "ceiling" },
        } }),
    )
    .await;
    ask(
        t::TASK_DID_TEMPLATES_CREATE_3_1,
        json!({ "contextId": "team", "template": template_with_callers_key("shared") }),
    )
    .await;
    done("import", import(&w).await);
    ask(
        t::TASK_CONTEXTS_UPDATE_DID_1_2,
        json!({ "id": "team", "did": team }),
    )
    .await;

    // The keys of the VTA's own DID, in place, and a passkey and a service there.
    let own = own_did_of(&mut w).await;
    let did = json!({ "did": own });
    let keys = |doc: &Value| doc["verificationMethod"].clone();
    let before = keys(&document_of(&w, &own).await);
    for task in [
        t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
        t::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0,
    ] {
        done(task, as_caller(&w, task, did.clone()).await);
    }
    assert_ne!(keys(&document_of(&w, &own).await), before);
    let service = with_a_service(&w, &own, 1).await;
    done("a service", update_document(&w, &own, &service).await);
    let passkey = SoftAuthenticator::new(0x33);
    done("a passkey", enrol(&w, &own, &passkey).await);
    let kept = document_of(&w, &own).await;

    // A backup, and what is lost after it.
    let bundle = export_backup(&w).await;
    let gone = json!({ "id": "team", "force": true, "abandonHostCopies": true });
    let task = t::TASK_CONTEXTS_DELETE_1_2;
    done(task, as_caller(&w, task, gone).await);
    let context = || vta_service::contexts::get_context(&w.ctx.contexts_ks, "team");
    assert!(context().await.unwrap().is_none());

    restore_backup(&w, &bundle).await;
    assert_eq!(context().await.unwrap().unwrap().did, Some(team));
    assert_eq!(document_of(&w, &own).await, kept);

    // The entry came back as it was, and is still enough.
    let mine = get_acl_entry(&w.ctx.acl_ks, &caller()).await.unwrap();
    assert_eq!(
        serde_json::to_value(mine.unwrap()).unwrap(),
        serde_json::to_value(&first).unwrap()
    );
    w.token = w.ctx.mint_token(&caller(), "admin", vec![]).await;
    let service = with_a_service(&w, &own, 2).await;
    done("after it", update_document(&w, &own, &service).await);
}

const PASSWORD: &str = "a long enough password";

/// A backup task the caller sends end to end, as a password needs.
async fn backup_task(w: &World, task: &str, payload: Value) -> Value {
    let reply = over_tsp(w, task, payload).await;
    assert!(reply["payload"]["code"].is_null(), "{task}: {reply}");
    reply["payload"].clone()
}

/// The descriptor of a backup of `w`, and its chunks.
async fn export_backup(w: &World) -> (Value, Vec<Value>) {
    let started = backup_task(
        w,
        t::TASK_BACKUP_INITIATE_EXPORT_1_1,
        json!({ "algorithm": "chunkedTrustTask", "password": PASSWORD }),
    )
    .await;
    let bundle = started["descriptor"].clone();
    let mut chunks = Vec::new();
    for index in 0..bundle["chunks"]["chunkCount"].as_u64().unwrap() {
        let ask = json!({ "bundleId": bundle["bundleId"], "index": index });
        chunks.push(backup_task(w, t::TASK_BACKUP_GET_CHUNK_1_0, ask).await);
    }
    (bundle, chunks)
}

/// Import `bundle` into `w`, and boot on it.
async fn restore_backup(w: &World, (bundle, chunks): &(Value, Vec<Value>)) {
    let started = backup_task(
        w,
        t::TASK_BACKUP_INITIATE_IMPORT_1_1,
        json!({ "algorithm": "chunkedTrustTask", "chunks": bundle["chunks"],
                "expectedSha256": bundle["expectedSha256"],
                "expectedSizeBytes": bundle["expectedSizeBytes"] }),
    )
    .await;
    let id = &started["descriptor"]["bundleId"];
    for chunk in chunks {
        let mut put = chunk.clone();
        put["bundleId"] = id.clone();
        put.as_object_mut().unwrap().remove("expiresAt");
        backup_task(w, t::TASK_BACKUP_PUT_CHUNK_1_0, put).await;
    }
    for (confirm, status) in [(false, "preview"), (true, "committed")] {
        let ask = json!({ "bundleId": id, "password": PASSWORD, "confirm": confirm });
        let reply = backup_task(w, t::TASK_BACKUP_FINALIZE_IMPORT_1_1, ask).await;
        assert_eq!(reply["status"], status, "{reply}");
    }
    let state = &w.ctx.state;
    let seed = state.key_engine.instance_seed_store().get().await;
    let mut config = state.config.read().await.clone();
    let applied = vta_service::restore::apply_pending_restore(
        &state.store,
        None,
        vta_service::restore::environment_of(None, false),
        &seed.unwrap().unwrap(),
        &mut config,
    )
    .await
    .unwrap();
    assert!(applied.is_some());
}
