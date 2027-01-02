//! What is removed for good is on record first: where the audit trail refuses the
//! row, nothing is removed.

use serde_json::{Value, json};
use trust_tasks_rs::{TrustTask, TypeUri};
use vta_sdk::trust_tasks as uris;
use vti_common::vault::get_stored_vault_entry;

use super::helpers::TrustTaskOutcome;
use super::vault_sign_audit_tests::{ENTRY, seed_entry};
use crate::test_support::{build_signing_test_app_state, refusing_audit_sink, super_admin_claims};

fn doc(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().unwrap();
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn text(out: &TrustTaskOutcome) -> String {
    String::from_utf8_lossy(&out.body).into_owned()
}

/// The outcomes the trail has for `action`, in alphabetical order: two rows of
/// one moment have none of their own.
pub(in crate::trust_tasks) async fn outcomes(
    state: &crate::server::AppState,
    action: &str,
) -> Vec<String> {
    let rows = rows(state, action).await;
    let mut outcomes: Vec<_> = rows.into_iter().map(|row| row.outcome).collect();
    outcomes.sort();
    outcomes
}

/// The rows the trail has for `action`.
async fn rows(
    state: &crate::server::AppState,
    action: &str,
) -> Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry> {
    let rows = state.audit_ks.prefix_iter_raw("log:").await.unwrap();
    rows.iter()
        .filter_map(|(_, raw)| crate::operations::audit::read_row(raw))
        .filter(|row| row.action == action)
        .collect()
}

#[tokio::test]
async fn an_unrecorded_vault_removal_removes_nothing() {
    let (state, _dir) = build_signing_test_app_state().await;
    seed_entry(&state).await;
    let mut deaf = state.clone();
    let sink = refusing_audit_sink();
    deaf.audit_sink = sink.clone();
    let auth = super_admin_claims();
    let delete = || {
        let payload = json!({ "id": ENTRY, "force": true });
        doc(uris::TASK_VAULT_DELETE_0_1, payload)
    };
    let purge = || doc(uris::TASK_VAULT_PURGE_0_1, json!({ "id": ENTRY }));

    let out = super::vault::handle_delete(&deaf, &auth, delete()).await;
    assert!(!out.status.is_success(), "{}", text(&out));
    assert_eq!(sink.refused(), ["vault.delete requested"]);
    let out = super::vault::handle_purge(&deaf, &auth, purge()).await;
    assert!(!out.status.is_success(), "{}", text(&out));
    assert_eq!(sink.refused(), ["vault.purge requested"]);
    let held = || get_stored_vault_entry(&state.vault_ks, ENTRY);
    assert!(held().await.unwrap().is_some(), "the entry stays");

    super::vault::handle_purge(&state, &auth, purge()).await;
    assert!(held().await.unwrap().is_none());
    assert_eq!(outcomes(&state, "vault.purge").await, ["requested"]);
}

#[tokio::test]
async fn an_unrecorded_context_deletion_removes_nothing() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "going", "Going")
        .await
        .unwrap();
    let mut deaf = state.clone();
    let sink = refusing_audit_sink();
    deaf.audit_sink = sink.clone();
    let auth = super_admin_claims();
    let delete = || {
        let payload = json!({ "id": "going", "force": true });
        doc(uris::TASK_CONTEXTS_DELETE_1_2, payload)
    };
    let held = || crate::contexts::get_context(&state.contexts_ks, "going");

    let out = super::contexts::handle_delete(&deaf, &auth, delete()).await;
    assert!(!out.status.is_success(), "{}", text(&out));
    assert_eq!(sink.refused(), ["context.delete requested"]);
    assert!(held().await.unwrap().is_some(), "the context stays");

    let out = super::contexts::handle_delete(&state, &auth, delete()).await;
    assert!(held().await.unwrap().is_none(), "{}", text(&out));
    let rows = outcomes(&state, crate::operations::contexts::CONTEXT_DELETED_ACTION).await;
    assert_eq!(rows, ["requested", "success"]);
}

/// One row holds 4,096 characters. A deletion that takes more says so in several,
/// all written before anything goes, so every context and DID in it is named.
#[tokio::test]
async fn a_context_deletion_names_all_that_goes() {
    let (state, _dir) = build_signing_test_app_state().await;
    let auth = super_admin_claims();
    let top = crate::contexts::create_context(&state.contexts_ks, "going", "Going")
        .await
        .unwrap();
    let mut going = vec![top.id.clone()];
    for n in 0..120 {
        let mut below = top.clone();
        below.id = format!("going/{n:0>50}");
        below.parent = Some(top.id.clone());
        crate::contexts::store_context(&state.contexts_ks, &below)
            .await
            .unwrap();
        going.push(below.id);
    }
    let payload = json!({ "id": "going", "force": true });
    let out =
        super::contexts::handle_delete(&state, &auth, doc(uris::TASK_CONTEXTS_DELETE_1_2, payload))
            .await;
    assert!(out.status.is_success(), "{}", text(&out));

    let rows = rows(&state, crate::operations::contexts::CONTEXT_DELETED_ACTION).await;
    let requested: Vec<_> = rows.iter().filter(|r| r.outcome == "requested").collect();
    assert!(requested.len() > 1, "{rows:?}");
    let named = requested
        .iter()
        .filter_map(|r| r.detail.clone())
        .collect::<Vec<_>>()
        .join(" ");
    for id in &going {
        assert!(named.contains(id.as_str()), "{id} is not named");
    }
    let ended: Vec<_> = rows.iter().filter(|r| r.outcome == "success").collect();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].detail.as_deref(), Some("contexts=121 dids=0"));
}
