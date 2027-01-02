//! A REST route that does what a Trust Task does meets that task's approval
//! rules, with the refusal the task gets.
//!
//! The routes are those `deprecation::rest_exceptions_table` declares, and every
//! served route that changes something is declared there or named in [`SIGN_IN`],
//! so a new one fails here until it is tried. That is read from the OpenAPI
//! document, which leaves out plain `.route()`s: `/trust-tasks`, whose dispatcher
//! asks the gate itself, and reads.

use axum::http::StatusCode;
use serde_json::{Value, json};

use vta_sdk::provision_integration::http::AdminScope;
use vta_service::deprecation::{RestException, rest_exceptions_table};
use vta_service::policy::{PolicyModule, storage::store_policy};
use vta_service::test_support::SoftAuthenticator;
use vti_common::acl::ApproveScope;

use super::another_subjects_keys::{ORIGIN, RP_ID, document_of, enrol, use_passkeys};
use super::narrowed_administrators::{
    APPROVER, BOTH, approve, approve_only, approver, did_of_context, name, rest, with_rights,
};
use super::signing_as_another_subject::{World, as_caller, world};

const PASSKEY: &str = "/did/verification-methods/passkey";
const CHALLENGE: &str = "/did/verification-methods/passkey/challenge";
const ONE_PASSKEY: &str = "/did/verification-methods/passkey/{fragment}";

/// The changing routes that are no administrator's act on a session, and so
/// name no task: the first boot of a TEE, whose claim the configured claim DID
/// signs, and the bytes of a restore, sent with the one-time token of a backup
/// task that met its own rules.
const NO_TASK: [(&str, &str); 2] = [
    ("POST", "/bootstrap/request"),
    ("POST", "/backup/blob/{bundle_id}"),
];

/// The changing routes that make a session, before there is a caller to hold.
const SIGN_IN: [(&str, &str); 2] = [
    ("POST", "/auth/passkey-login/start"),
    ("POST", "/auth/passkey-login/finish"),
];

#[test]
fn every_changing_rest_route_is_declared() {
    let spec = serde_json::to_value(vta_service::routes::openapi_spec()).expect("spec");
    let mut changing = Vec::new();
    for (path, item) in spec["paths"].as_object().expect("paths") {
        for method in ["post", "put", "patch", "delete"] {
            if item.get(method).is_some() {
                changing.push((method.to_uppercase(), path.clone()));
            }
        }
    }
    assert!(changing.len() >= 5, "the document lists them: {changing:?}");
    changing.retain(|(method, path)| {
        let is = |m: &str, p: &str| m == method.as_str() && p == path.as_str();
        !rest_exceptions_table().iter().any(|r| is(r.method, r.path))
            && !SIGN_IN.iter().any(|(m, p)| is(m, p))
    });
    assert!(
        changing.is_empty(),
        "changes something over REST; which task's rules hold it? {changing:?}"
    );
}

/// Rules are enforced from here on: `decision` for `task`, all else allowed.
async fn rule(w: &World, task: &str, decision: Value) {
    {
        let mut cfg = w.ctx.config.write().await;
        cfg.policy.enforcement = true;
        cfg.policy
            .approver_sets
            .insert("operators".into(), vec![approver()]);
    }
    let stamp = "2026-07-14T00:00:00Z".to_string();
    let row = PolicyModule {
        id: "approvals".into(),
        name: "approvals".into(),
        description: None,
        module: format!(
            "package vta.policy\nimport rego.v1\nasked := input.request.typeUri == \"{task}\"\n\
             decision := {decision} if asked\n\
             decision := {{\"decision\": \"allow\"}} if not asked\n"
        ),
        applies_to: vec![],
        priority: 0,
        enabled: true,
        version: 1,
        created_at: stamp.clone(),
        updated_at: stamp,
        ext: Value::Null,
    };
    store_policy(&w.ctx.policy_ks, &row).await.unwrap();
}

/// One of the routes, ready to be called: its path, and its task's payload,
/// which is the body where the route has one.
struct Call {
    did: String,
    path: String,
    payload: Value,
}

async fn ready(w: &World, row: &RestException) -> Call {
    use_passkeys(w).await;
    name(w, &approve_only(ApproveScope::All)).await;
    let did = did_of_context(w, "https://second.example/").await;
    let a = SoftAuthenticator::new(0x33);
    let (path, payload) = match (row.method, row.path) {
        ("GET", PASSKEY) => (format!("{PASSKEY}?did={did}"), json!({ "did": did })),
        ("POST", CHALLENGE) => (CHALLENGE.to_string(), json!({ "did": did })),
        ("POST", PASSKEY) => {
            let (status, started) = rest(w, "POST", CHALLENGE, json!({ "did": did })).await;
            assert_eq!(status, StatusCode::OK, "{started}");
            let r = a.register(RP_ID, ORIGIN, started["challenge"].as_str().unwrap());
            let answer = json!({
                "did": did, "ceremonyId": started["ceremonyId"],
                "credentialId": r.credential_id,
                "publicKeyMultibase": r.public_key_multibase,
                "coseAlgorithm": r.cose_algorithm,
                "attestationObject": r.attestation_object,
                "clientDataJSON": r.client_data_json,
                "authenticatorData": r.authenticator_data, "transports": [],
            });
            (PASSKEY.to_string(), answer)
        }
        ("DELETE", ONE_PASSKEY) => {
            let (status, enrolled) = enrol(w, &did, &a).await;
            assert_eq!(status, StatusCode::OK, "{enrolled}");
            let vm = &enrolled["payload"]["verificationMethod"]["id"];
            let fragment = vm.as_str().unwrap().rsplit('#').next().unwrap();
            (
                format!("{PASSKEY}/{fragment}?did={did}"),
                json!({ "did": did, "fragment": fragment }),
            )
        }
        other => panic!("{other:?} does a Trust Task's work: call it here"),
    };
    Call { did, path, payload }
}

#[tokio::test]
async fn a_rest_route_meets_the_rules_of_its_task() {
    let mut ran = Vec::new();
    for row in rest_exceptions_table() {
        let Some(task) = row.twin.filter(|_| row.protocol == "WebAuthn") else {
            assert!(
                row.method == "GET" || NO_TASK.contains(&(row.method, row.path)),
                "{} {} changes something and names no task whose rules hold it",
                row.method,
                row.path
            );
            continue;
        };
        for asks in ["deny", "requireStepUp", "requireConsent"] {
            let what = format!("{} {} under {asks}", row.method, row.path);
            let w = world(AdminScope::Context, with_rights(BOTH)).await;
            let call = ready(&w, row).await;
            let before = document_of(&w, &call.did).await;
            let decision = match asks {
                "requireConsent" => json!({ "decision": asks, "requireConsent": {
                    "approverSet": "operators", "minApprovals": 1, "excludeRequester": true } }),
                _ => json!({ "decision": asks, "explanation": "not this one" }),
            };
            rule(&w, task, decision).await;

            let ask = || rest(&w, row.method, &call.path, call.payload.clone());
            let (status, body) = ask().await;
            if status.is_success() {
                let changed = document_of(&w, &call.did).await != before;
                ran.push(format!("{what}: {status}, DID document changed: {changed}"));
                continue;
            }
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
            assert_eq!(document_of(&w, &call.did).await, before, "{what}");

            // What the task is told, asked the same.
            let (_, of_task) = as_caller(&w, task, call.payload.clone()).await;
            let of_task = &of_task["payload"];
            match asks {
                "deny" => {
                    assert!(body.to_string().contains("not this one"), "{what}: {body}");
                    assert!(of_task.to_string().contains("not this one"), "{of_task}");
                }
                "requireStepUp" => {
                    assert_eq!(body["error"], "auth:step_up_required", "{what}: {body}");
                    for member in ["requiredAcr", "approveRequest"] {
                        assert!(!body[member].is_null(), "{what}: {body}");
                        assert!(!of_task["details"][member].is_null(), "{of_task}");
                    }
                }
                _ => {
                    assert_eq!(body["error"], "auth:consent_required", "{what}: {body}");
                    // The same question, not a second one.
                    for member in ["challenge", "payloadDigest", "minApprovals"] {
                        assert_eq!(body[member], of_task["details"][member], "{what}");
                    }
                    let held = json!({ "payload": { "details": body } });
                    let (status, body) = approve(&w, APPROVER, &held).await;
                    assert!(status.is_success(), "{what}: {body}");
                    let (status, body) = ask().await;
                    assert!(status.is_success(), "{what}, approved: {status} {body}");
                    let (status, body) = ask().await;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{what}, again: {body}");
                    assert_eq!(body["error"], "auth:consent_required", "{what}: {body}");
                }
            }
        }
    }
    assert!(ran.is_empty(), "ran against the rule:\n{}", ran.join("\n"));
}
