//! One act under several task names, at the gate and at the write.

use std::sync::{Arc, OnceLock};

use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vta_sdk::trust_tasks as t;
use vti_common::acl::{AclEntry, ApproveScope, Role, get_acl_entry, store_acl_entry};

use super::same_act::{NOTE, Seen};
use crate::auth::AuthClaims;
use crate::auth::standing::{self, ClaimsSource};
use crate::operations::acl::write_hook;
use crate::operations::acl_v0_3::{self, UpdateBody, adds_rights, update_adds_rights};
use crate::server::AppState;
use crate::test_support::{build_signing_test_app_state, super_admin_claims};

const SUBJECT: &str = "did:key:zSubject";
const NOBODY: &str = "did:key:zNobody";

fn stored() -> AclEntry {
    AclEntry::new(SUBJECT, Role::Application, "did:key:zGranter")
        .with_contexts(vec!["a".into(), "b".into()])
}

/// A VTA that enforces its rules: all is allowed that `policies` do not decide.
async fn vta(policies: &[(&str, &str)]) -> (AppState, tempfile::TempDir) {
    let (state, dir) = build_signing_test_app_state().await;
    state.config.write().await.policy.enforcement = true;
    store_acl_entry(&state.acl_ks, &stored()).await.unwrap();
    policy(
        &state,
        "allow-all",
        -1,
        r#"decision := {"decision": "allow"}"#,
    )
    .await;
    ruled(&state, policies).await;
    (state, dir)
}

/// Puts `policies` in the place of those before: one VTA serves many cases.
async fn ruled(state: &AppState, policies: &[(&str, &str)]) {
    for i in 0..4 {
        crate::policy::storage::delete_policy(&state.policy_ks, &format!("mine-{i}"))
            .await
            .unwrap();
    }
    for (i, (uri, decision)) in policies.iter().enumerate() {
        let body = format!(
            r#"decision := {{"decision": "{decision}"}} if input.request.typeUri == "{uri}""#
        );
        policy(state, &format!("mine-{i}"), 10 + i as i32, &body).await;
    }
}

async fn policy(state: &AppState, id: &str, priority: i32, body: &str) {
    let now = "2026-12-31T00:00:00Z".to_string();
    let row = crate::policy::PolicyModule {
        id: id.into(),
        name: id.into(),
        description: None,
        module: format!("package vta.policy\nimport rego.v1\n{body}"),
        applies_to: vec![],
        priority,
        enabled: true,
        version: 1,
        created_at: now.clone(),
        updated_at: now,
        ext: Value::Null,
    };
    crate::policy::storage::store_policy(&state.policy_ks, &row)
        .await
        .unwrap();
}

/// What the gate answers, without what is new each time, and what it noted.
async fn gate(
    state: &AppState,
    auth: &AuthClaims,
    uri: &str,
    payload: &Value,
) -> (Option<String>, Option<Seen>) {
    let doc: TrustTask<Value> = serde_json::from_value(json!({
        "id": "urn:uuid:00000000-0000-0000-0000-000000000001",
        "type": uri,
        "issuer": auth.did,
        "recipient": "did:example:vta",
        "issuedAt": "2026-12-31T00:00:00Z",
        "payload": payload,
    }))
    .unwrap();
    let note = Arc::new(OnceLock::new());
    let mut delegated = Vec::new();
    let refused = NOTE
        .scope(
            Arc::clone(&note),
            super::policy_gate::policy_gate(state, auth, uri, &doc, &mut delegated),
        )
        .await;
    let text = refused.map(|r| String::from_utf8(r.body).unwrap());
    (text, note.get().copied())
}

fn grant(subject: &str) -> Value {
    json!({ "entry": {
        "subject": subject, "role": "application",
        "act": { "scope": "contexts", "contexts": ["a", "b"] },
        "keys": { "scope": "all" }, "capabilities": { "scope": "ceiling" },
        "purposes": { "scope": "any" },
    }})
}

fn update(member: &str, value: Value) -> Value {
    json!({ "subject": SUBJECT, member: value })
}

fn act_in(contexts: &[&str]) -> Value {
    update("act", json!({ "scope": "contexts", "contexts": contexts }))
}

/// Each name and each direction, written out here and not read from the list:
/// the request, a payload that does the other act, one that does not (where
/// there is one), and the other name.
fn cases() -> Vec<(&'static str, Value, Option<Value>, &'static str)> {
    let role = |from: &str, to: &str| json!({ "subject": SUBJECT, "fromRole": from, "toRole": to });
    let id = |force: Value| json!({ "id": "x", "force": force });
    let mut out = vec![
        (
            t::TASK_ACL_GRANT_0_3,
            grant(SUBJECT),
            Some(grant(NOBODY)),
            t::TASK_ACL_UPDATE_0_3,
        ),
        (
            t::TASK_ACL_UPDATE_0_3,
            act_in(&["a", "b", "c"]),
            Some(update("label", json!("new"))),
            t::TASK_ACL_GRANT_0_3,
        ),
        (
            t::TASK_VAULT_DELETE_0_1,
            id(json!(true)),
            Some(id(json!(false))),
            t::TASK_VAULT_PURGE_0_1,
        ),
        (
            t::TASK_VAULT_DELETE_0_1,
            id(json!("yes")),
            Some(json!({ "id": "x" })),
            t::TASK_VAULT_PURGE_0_1,
        ),
        (
            t::TASK_VAULT_PURGE_0_1,
            json!({ "id": "x" }),
            None,
            t::TASK_VAULT_DELETE_0_1,
        ),
        (
            t::TASK_VAULT_CREDENTIALS_DELETE_0_1,
            id(json!(true)),
            Some(id(json!(false))),
            t::TASK_VAULT_CREDENTIALS_PURGE_0_1,
        ),
        (
            t::TASK_VAULT_CREDENTIALS_PURGE_0_1,
            json!({ "id": "x" }),
            None,
            t::TASK_VAULT_CREDENTIALS_DELETE_0_1,
        ),
        (
            t::TASK_CONTEXTS_UPDATE_1_0,
            json!({ "id": "a", "did": "did:key:zNew" }),
            Some(json!({ "id": "a", "name": "new", "did": null })),
            t::TASK_CONTEXTS_UPDATE_DID_1_2,
        ),
        (
            t::TASK_CONTEXTS_UPDATE_DID_1_2,
            json!({ "id": "a", "did": "did:key:zNew" }),
            None,
            t::TASK_CONTEXTS_UPDATE_1_0,
        ),
        (
            t::TASK_VTA_APP_STATE_PUT_1_1,
            json!({ "contextId": "a", "namespace": "n", "key": "k", "value": 1 }),
            None,
            t::TASK_VTA_APP_STATE_PUT_MANY_1_1,
        ),
        (
            t::TASK_VTA_APP_STATE_PUT_MANY_1_1,
            json!({ "contextId": "a", "namespace": "n", "entries": [{ "key": "k", "value": 1 }] }),
            None,
            t::TASK_VTA_APP_STATE_PUT_1_1,
        ),
        (
            t::TASK_VTA_DIDS_UPDATE_1_3,
            json!({ "did": "did:webvh:x" }),
            None,
            t::TASK_WEBVH_DIDS_UPDATE_1_5,
        ),
        (
            t::TASK_WEBVH_DIDS_UPDATE_1_5,
            json!({ "did": "did:webvh:x" }),
            None,
            t::TASK_VTA_DIDS_UPDATE_1_3,
        ),
    ];
    for other in [t::TASK_ACL_GRANT_0_3, t::TASK_ACL_UPDATE_0_3] {
        out.push((
            t::TASK_ACL_CHANGE_ROLE_0_3,
            role("reader", "application"),
            Some(role("application", "reader")),
            other,
        ));
        out.push((
            t::TASK_ACL_CHANGE_ROLE_0_3,
            role("application", "admin"),
            Some(role("reader", "reader")),
            other,
        ));
        out.push((
            t::TASK_ACL_CHANGE_ROLE_0_3,
            role("application", "no-such-role"),
            None,
            other,
        ));
    }
    out
}

#[tokio::test]
async fn a_rule_holds_the_act_under_each_of_its_names() {
    let (state, _dir) = vta(&[]).await;
    let auth = super_admin_claims();
    for (request, does, does_not, other) in cases() {
        // The other name in the version served, and in one that nobody serves.
        let (task, _) = other.rsplit_once('/').unwrap();
        for named in [other.to_string(), format!("{task}/9.9")] {
            ruled(&state, &[(&named, "deny")]).await;
            let (refused, _) = gate(&state, &auth, request, &does).await;
            let refused =
                refused.unwrap_or_else(|| panic!("{request} passed the rule for {named}"));
            assert!(refused.contains(&named), "{request}: {refused}");
            if let Some(does_not) = &does_not {
                let (refused, _) = gate(&state, &auth, request, does_not).await;
                assert_eq!(refused, None, "{request} {does_not} does not do {named}");
            }
        }
    }
}

/// A policy that decides the request by name is taken at its word, and one that
/// refuses only the other name above it is still heard.
#[tokio::test]
async fn a_policy_that_names_the_request_decides_it() {
    let (state, _dir) = vta(&[]).await;
    let auth = super_admin_claims();
    for (request, does, _, other) in cases() {
        ruled(&state, &[(other, "deny"), (request, "allow")]).await;
        assert_eq!(
            gate(&state, &auth, request, &does).await.0,
            None,
            "{request}"
        );
        ruled(&state, &[(request, "allow"), (other, "deny")]).await;
        let refused = gate(&state, &auth, request, &does).await.0;
        assert!(refused.is_some(), "{request} below the refusal of {other}");
    }
}

/// What is allowed under one name loosens nothing under the other: the stricter
/// answer stands, whichever of the two policies comes first.
#[tokio::test]
async fn an_allow_for_the_other_name_loosens_nothing() {
    let (state, _dir) = vta(&[]).await;
    let mut auth = super_admin_claims();
    auth.acr = "aal1".into();
    for (request, does, _, other) in cases() {
        for strict in ["deny", "requireStepUp"] {
            for policies in [
                [(request, strict), (other, "allow")],
                [(other, "allow"), (request, strict)],
            ] {
                ruled(&state, &policies).await;
                let refused = gate(&state, &auth, request, &does).await.0;
                assert!(refused.is_some(), "{request} {strict}, {other} allowed");
            }
        }
    }
}

/// The policies themselves, and the tasks an approval is given with, do no
/// listed act: no rule for something else stands before them.
#[test]
fn the_policies_and_the_ceremonies_are_on_no_row() {
    use vta_sdk::approvals::same_act::SAME_ACTS;
    for row in SAME_ACTS {
        for task in [row.request, row.also] {
            for apart in ["policy/", "auth/", "task-consent/"] {
                assert!(!task.starts_with(apart), "{row:?}");
            }
        }
    }
}

/// The gate says the same of an entry the caller may not read as of none.
#[tokio::test]
async fn the_gate_does_not_tell_of_an_entry_the_caller_may_not_read() {
    let (state, _dir) = vta(&[]).await;
    // One whose context the entry has, but who manages nothing.
    let no_manager = AuthClaims {
        role: Role::Reader,
        ..context_admin("a")
    };
    let hidden = "did:key:zHidden";
    for auth in [context_admin("elsewhere"), no_manager] {
        for decision in ["deny", "requireStepUp"] {
            for named in [t::TASK_ACL_GRANT_0_3, t::TASK_ACL_UPDATE_0_3] {
                ruled(&state, &[(named, decision)]).await;
                let entry = AclEntry::new(hidden, Role::Application, "did:key:zGranter")
                    .with_contexts(vec!["a".into()]);
                let requests = [
                    (t::TASK_ACL_GRANT_0_3, grant(hidden)),
                    (
                        t::TASK_ACL_UPDATE_0_3,
                        json!({ "subject": hidden, "label": "new" }),
                    ),
                    (
                        t::TASK_ACL_UPDATE_0_3,
                        json!({ "subject": hidden, "act": { "scope": "contexts", "contexts": ["a"] } }),
                    ),
                    (
                        t::TASK_ACL_CHANGE_ROLE_0_3,
                        json!({ "subject": hidden, "fromRole": "reader", "toRole": "application" }),
                    ),
                ];
                for (uri, payload) in requests {
                    let none = shape(gate(&state, &auth, uri, &payload).await);
                    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
                    let there = shape(gate(&state, &auth, uri, &payload).await);
                    vti_common::acl::delete_acl_entry(&state.acl_ks, hidden)
                        .await
                        .unwrap();
                    assert_eq!(
                        none, there,
                        "{uri} by {:?} under {named} {decision}",
                        auth.role
                    );
                }
            }
        }
    }
}

/// What the gate cannot judge, or not for this caller, is asked about.
#[tokio::test]
async fn what_cannot_be_judged_counts_as_doing_the_other_act() {
    let (state, _dir) = vta(&[]).await;
    let admin = super_admin_claims();
    let reader = AuthClaims {
        role: Role::Reader,
        ..context_admin("a")
    };
    let label = |subject: &str| json!({ "subject": subject, "label": "new" });
    let update = t::TASK_ACL_UPDATE_0_3;
    let as_grant = t::TASK_ACL_GRANT_0_3;
    for (auth, request, payload, named) in [
        (&admin, update, label(NOBODY), as_grant),
        (
            &admin,
            update,
            json!({ "subject": SUBJECT, "act": 5 }),
            as_grant,
        ),
        (&admin, update, json!({ "label": "new" }), as_grant),
        (&reader, update, label(SUBJECT), as_grant),
        (&reader, as_grant, grant(NOBODY), update),
    ] {
        ruled(&state, &[(named, "deny")]).await;
        let (refused, seen) = gate(&state, auth, request, &payload).await;
        assert!(refused.is_some(), "{request} {payload} by {:?}", auth.role);
        assert_eq!(seen, None, "{request} {payload}");
    }
}

fn context_admin(context: &str) -> AuthClaims {
    AuthClaims {
        did: "did:key:zContextAdmin".into(),
        role: Role::Admin,
        allowed_contexts: vec![context.into()],
        ..super_admin_claims()
    }
}

/// An answer without the ids, times and signatures that are new in each.
fn shape((answer, seen): (Option<String>, Option<Seen>)) -> (Option<Value>, Option<Seen>) {
    fn blank(v: &mut Value) {
        match v {
            Value::Object(members) => {
                for (name, value) in members {
                    match name.as_str() {
                        "id" | "threadId" | "issuedAt" | "created" | "challenge" | "proofValue" => {
                            *value = Value::Null;
                        }
                        _ => blank(value),
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(blank),
            _ => {}
        }
    }
    let answer = answer.map(|text| {
        let mut v: Value = serde_json::from_str(&text).unwrap();
        blank(&mut v);
        v
    });
    (answer, seen)
}

/// Each axis an update has, from an entry that is limited on all of them:
/// `(member, value, adds rights)`.
fn amendments() -> Vec<(Value, bool)> {
    let ext = |member: &str, value: Value| update("ext", json!({ member: value }));
    let rooms = "org.openvtc.rooms";
    let lifetime = "org.openvtc.presentation-lifetime-secs";
    vec![
        (update("label", json!("new")), false),
        (update("label", Value::Null), false),
        (act_in(&["a", "b"]), false),
        (act_in(&["a", "b", "c"]), true),
        (update("keys", json!({ "scope": "none" })), false),
        (
            update("keys", json!({ "scope": "listed", "keys": ["k1"] })),
            false,
        ),
        (
            update("keys", json!({ "scope": "listed", "keys": ["k1", "k3"] })),
            true,
        ),
        (update("keys", json!({ "scope": "all" })), true),
        (
            update(
                "capabilities",
                json!({ "scope": "listed", "grants": [{ "capability": "sign" }] }),
            ),
            false,
        ),
        (update("capabilities", json!({ "scope": "ceiling" })), true),
        (update("approve", json!({ "scope": "none" })), false),
        (
            update(
                "approve",
                json!({ "scope": "contexts", "contexts": ["a", "b"] }),
            ),
            true,
        ),
        (update("expiresAt", json!("2099-01-01T00:00:00Z")), false),
        (update("expiresAt", json!("2101-01-01T00:00:00Z")), true),
        (update("expiresAt", Value::Null), true),
        (update("stepUp", json!({ "require": null })), true),
        (update("stepUp", json!({ "require": "self" })), false),
        (update("purposes", json!({ "scope": "any" })), true),
        (ext(rooms, json!(["did:key:zRoomA"])), true),
        (ext(rooms, json!([])), false),
        (ext(rooms, Value::Null), true),
        (ext(lifetime, json!(60)), false),
        (ext(lifetime, json!(7200)), true),
        (ext(lifetime, Value::Null), true),
    ]
}

fn limited() -> AclEntry {
    let mut e = stored();
    e.allowed_keys = Some(["k1".to_string(), "k2".to_string()].into());
    e.capabilities = vec![
        vti_common::acl::Capability::Sign,
        vti_common::acl::Capability::MemoryRead,
    ];
    e.approve_scope = ApproveScope::Contexts(vec!["a".into()]);
    e.expires_at = Some(4_102_444_800); // 2100-01-01
    e.step_up_require = Some(vti_common::auth::step_up::StepUpMode::SelfApprove);
    e.purposes =
        serde_json::from_value(json!({ "scope": "listed", "purposes": ["taskExecution"] }))
            .unwrap();
    e.presentation_rooms =
        Some(["did:key:zRoomA".to_string(), "did:key:zRoomB".to_string()].into());
    e.presentation_room_until = [("did:key:zRoomA".to_string(), 4_102_444_800)].into();
    e.presentation_lifetime_secs = Some(3_600);
    e
}

/// The gate foresees what the write does, on every axis, and errs only towards
/// asking.
#[tokio::test]
async fn the_gate_foresees_which_updates_add_rights() {
    let (state, _dir) = vta(&[]).await;
    for context in ["a", "b", "c"] {
        crate::contexts::create_context(&state.contexts_ks, context, context)
            .await
            .unwrap();
    }
    let auth = super_admin_claims();
    store_acl_entry(
        &state.acl_ks,
        &AclEntry::new(&auth.did, Role::Admin, "test"),
    )
    .await
    .unwrap();
    for (payload, adds) in amendments() {
        let body = UpdateBody::from_payload(&payload).unwrap();
        assert_eq!(update_adds_rights(&limited(), &body), adds, "{payload}");

        store_acl_entry(&state.acl_ks, &limited()).await.unwrap();
        run_update(&state, &auth, body, None)
            .await
            .unwrap_or_else(|e| panic!("{payload}: {e:?}"));
        let after = get_acl_entry(&state.acl_ks, SUBJECT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(adds_rights(&limited(), &after), adds, "written: {payload}");
    }
    // States everything and changes nothing: that vouches for the entry.
    let wire = json!({
        "subject": SUBJECT, "act": { "scope": "contexts", "contexts": ["a", "b"] },
        "keys": { "scope": "all" }, "capabilities": { "scope": "ceiling" },
        "approve": { "scope": "none" }, "purposes": { "scope": "any" },
    });
    let body = UpdateBody::from_payload(&wire).unwrap();
    assert!(update_adds_rights(&stored(), &body));
    // So does one that states a grant to attest, whatever is stored.
    let body = UpdateBody::from_payload(&update(
        "capabilities",
        json!({ "scope": "listed", "grants": [
            { "capability": "sign" },
            { "capability": "memory-read" },
            { "capability": "sign-attestation", "resource": "did:web:a.example" },
        ]}),
    ))
    .unwrap();
    assert!(update_adds_rights(&limited(), &body));

    let promoted = AclEntry {
        role: Role::Initiator,
        ..stored()
    };
    assert!(adds_rights(&stored(), &promoted));
}

async fn run_update(
    state: &AppState,
    auth: &AuthClaims,
    body: UpdateBody,
    seen: Option<Seen>,
) -> Result<Value, acl_v0_3::V03Error> {
    let note = Arc::new(OnceLock::new());
    if let Some(seen) = seen {
        note.set(seen).unwrap();
    }
    let run = acl_v0_3::update(
        &state.acl_ks,
        &state.audit_sink,
        &state.contexts_ks,
        auth,
        body,
        None,
        "test",
    );
    NOTE.sync_scope(note, || {
        standing::with_dispatch(state, ClaimsSource::Entry, auth, Vec::new(), run)
    })
    .await
}

/// The write does no more than the gate was asked about: where the entry is
/// another one by then, the update is judged again.
#[tokio::test]
async fn an_entry_changed_after_the_gate_is_not_widened_unasked() {
    let (state, _dir) = vta(&[]).await;
    let auth = super_admin_claims();
    store_acl_entry(
        &state.acl_ks,
        &AclEntry::new(&auth.did, Role::Admin, "test"),
    )
    .await
    .unwrap();
    for context in ["a", "b"] {
        crate::contexts::create_context(&state.contexts_ks, context, context)
            .await
            .unwrap();
    }
    let payload = act_in(&["a", "b"]);
    let (_, seen) = gate(&state, &auth, t::TASK_ACL_UPDATE_0_3, &payload).await;
    assert_eq!(seen, Some(Seen::AddsNothing));

    let acl_ks = state.acl_ks.clone();
    let narrows: write_hook::Hook = Arc::new(move || {
        let acl_ks = acl_ks.clone();
        Box::pin(async move {
            let narrowed = stored().with_contexts(vec!["a".into()]);
            store_acl_entry(&acl_ks, &narrowed).await.unwrap();
        })
    });
    let body = UpdateBody::from_payload(&payload).unwrap();
    let refused = write_hook::BEFORE_WRITE
        .scope(narrows, run_update(&state, &auth, body, seen))
        .await;
    assert!(
        format!("{refused:?}").contains("send it again"),
        "{refused:?}"
    );
    let now = get_acl_entry(&state.acl_ks, SUBJECT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(now.allowed_contexts, ["a"]);

    // An entry made after the gate saw none is not changed by the grant.
    let (_, seen) = gate(&state, &auth, t::TASK_ACL_GRANT_0_3, &grant(NOBODY)).await;
    assert_eq!(seen, Some(Seen::NoEntry));
    let body = UpdateBody::from_payload(&update("label", json!("new"))).unwrap();
    let refused = run_update(&state, &auth, body, seen).await;
    assert!(
        format!("{refused:?}").contains("use acl/update"),
        "{refused:?}"
    );
}

/// Said once at start, each naming the pair.
#[tokio::test]
async fn the_start_names_what_a_rule_leaves_open_or_holds_besides() {
    let disable = t::TASK_DEVICE_DISABLE_0_1;
    let upsert = t::TASK_POLICY_UPSERT_0_3.replace("0.3", "0.2");
    let (state, _dir) = vta(&[
        (t::TASK_ACL_GRANT_0_3, "deny"),
        (disable, "deny"),
        (&upsert, "deny"),
    ])
    .await;
    let said = super::version_warnings(&state).await.unwrap();
    let once = |parts: &[&str]| {
        let n = said
            .iter()
            .filter(|w| parts.iter().all(|p| w.contains(p)))
            .count();
        assert_eq!(n, 1, "{parts:?} in {said:#?}");
    };
    once(&[
        "mine-0",
        t::TASK_ACL_GRANT_0_3,
        t::TASK_ACL_UPDATE_0_3,
        "adds rights",
    ]);
    once(&["mine-1", disable, "`device/wipe`", "nothing holds"]);
    once(&["mine-2", &upsert, "not served"]);
}
