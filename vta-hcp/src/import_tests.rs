//! `hcp/import` (HCP 5.4.3): the Management Client loads an export. Every
//! response is validated against its pinned schema.

#![allow(deprecated)] // the superseded versions are still served and still tested.

use serde_json::{Value, json};

use crate::VtaHcp;
use crate::ctx::{ManagementAuthority, RequestOrigin, Vid};
use crate::entry_ops_tests::{assert_valid, person_creates};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{EventOutcome, HcpEventKind};
use crate::model::EntryId;
use crate::provider::HcpProvider;
use crate::tests::{ADMIN, Harness, admin_origin};
use crate::wire::{entries_revise_0_2, entries_withdraw_0_2, export, import};

fn by(origin: &RequestOrigin) -> ManagementAuthority {
    ManagementAuthority::from_enrolled_admin(origin, &Vid::new(ADMIN)).unwrap()
}

const RULE_ID: &str = "urn:uuid:712a4602-9af5-401f-b0bf-8f631dd82a5b";

/// A person with a revised entry, a withdrawn one, a directive and a rule,
/// exported whole.
async fn exported_from_a_seeded_provider() -> (Value, String, String) {
    let h = Harness::new();
    let now = crate::clock::now();
    let kept = person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let gone = person_creates(&h, "Allergic to peanuts", &["health_context"], now).await;
    let origin = admin_origin();
    let ctx = h.ctx(&origin, now);
    let by = by(&origin);
    let revise: entries_revise_0_2::Payload = serde_json::from_value(json!({
        "entryId": kept.as_str(),
        "expectedVersion": 1,
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Prefers an aisle seat" },
        "reason": "Changed their mind.",
    }))
    .unwrap();
    VtaHcp
        .revise_entry_managed(&ctx, &by, &revise)
        .await
        .unwrap();
    let withdraw: entries_withdraw_0_2::Payload =
        serde_json::from_value(json!({ "entryId": gone.as_str(), "reason": "Forget it." }))
            .unwrap();
    VtaHcp
        .withdraw_entry_managed(&ctx, &by, &withdraw)
        .await
        .unwrap();
    let directive: crate::wire::directives_set::Payload = serde_json::from_value(json!({
        "action": "share", "effect": "deny", "text": "Never pass my preferences on.",
    }))
    .unwrap();
    VtaHcp.set_directive(&ctx, &by, &directive).await.unwrap();
    let rule: crate::wire::rules_set::Payload = serde_json::from_value(json!({
        "operators": ["ads.example"], "categories": ["health_context"],
    }))
    .unwrap();
    VtaHcp.set_rule(&ctx, &by, &rule).await.unwrap();
    let ex: export::Payload = serde_json::from_value(json!({})).unwrap();
    let r = VtaHcp.export(&ctx, &by, &ex).await.unwrap();
    let v = serde_json::to_value(&r).unwrap();
    (
        v["export"].clone(),
        kept.as_str().to_owned(),
        gone.as_str().to_owned(),
    )
}

/// The import payload, as received, and its generated type.
fn payload(received: &Value) -> import::Payload {
    serde_json::from_value(received.clone()).unwrap()
}

async fn run(h: &Harness, received: Value) -> Result<crate::import::ImportOutcome, HcpError> {
    let origin = admin_origin();
    VtaHcp
        .import(
            &h.ctx(&origin, crate::clock::now()),
            &by(&origin),
            &payload(&received),
            &received,
        )
        .await
}

fn outcomes(r: &crate::import::ImportOutcome) -> Vec<(String, String)> {
    let v = serde_json::to_value(&r.response).unwrap();
    v["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            (
                o["id"].as_str().unwrap().to_owned(),
                o["outcome"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// The outcome of the entry `id`, and its reason where it has one.
fn outcome_of(r: &crate::import::ImportOutcome, id: &str) -> (String, Option<String>) {
    let v = serde_json::to_value(&r.response).unwrap();
    let o = v["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == id)
        .unwrap()
        .clone();
    (
        o["outcome"].as_str().unwrap().to_owned(),
        o["reason"].as_str().map(str::to_owned),
    )
}

/// Everything an export says of the person's context, less who exported it
/// and when (re-stamped by each export).
fn content(export: &Value) -> Value {
    let mut e = export.clone();
    let obj = e.as_object_mut().unwrap();
    obj.remove("exportedBy");
    obj.remove("exportedAt");
    e
}

#[tokio::test]
async fn hcp_5_4_3_an_export_round_trips_through_an_import() {
    let (exported, kept, gone) = exported_from_a_seeded_provider().await;

    // A fresh provider.
    let h = Harness::new();
    let r = run(&h, json!({ "export": exported })).await.unwrap();
    assert_valid(&r.response);
    assert_eq!(outcomes(&r).len(), 2, "one outcome per entry");
    assert_eq!(outcome_of(&r, &kept).0, "imported");
    assert_eq!(
        outcome_of(&r, &gone).0,
        "skipped",
        "deleted stays deleted: omitted, so skipped"
    );

    let origin = admin_origin();
    let ex: export::Payload = serde_json::from_value(json!({})).unwrap();
    let again = VtaHcp
        .export(&h.ctx(&origin, crate::clock::now()), &by(&origin), &ex)
        .await
        .unwrap();
    let again = serde_json::to_value(&again).unwrap()["export"].clone();

    // The entry, its version, assertion, classification and provenance as
    // exported; the rule and the directive under their own ids.
    let mut expected = content(&exported);
    expected["entries"] = json!(
        exported["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["id"] == kept.as_str())
            .cloned()
            .collect::<Vec<_>>()
    );
    assert_eq!(content(&again), expected);
    assert_eq!(again["entries"][0]["record"]["version"], 2);
    assert_eq!(
        again["entries"][0]["record"]["provenance"],
        exported["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == kept.as_str())
            .unwrap()["record"]["provenance"],
        "provenance is preserved"
    );

    // One `context.imported` listing each entry and its outcome, then the
    // rule and directive set as the person's own.
    let index = h.index().await;
    let imported: Vec<_> = index
        .iter()
        .filter(|r| r.event.kind == HcpEventKind::ContextImported)
        .collect();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].event.outcome, EventOutcome::Success);
    assert_eq!(imported[0].event.imported.len(), 2);
    // HCP 8.2: `data.outcomes`, each entry's `id` and outcome.
    let origin = admin_origin();
    let ev = crate::audit::event_json(
        &h.ctx(&origin, crate::clock::now()),
        &by(&origin),
        imported[0],
    )
    .await
    .unwrap();
    let logged = ev["data"]["outcomes"].as_array().unwrap();
    assert_eq!(logged.len(), 2);
    assert!(
        logged
            .iter()
            .any(|o| o["id"] == kept.as_str() && o["outcome"] == "imported")
    );
    assert!(index.iter().any(|r| r.event.kind == HcpEventKind::RuleSet));
    assert!(
        index
            .iter()
            .any(|r| r.event.kind == HcpEventKind::DirectiveSet)
    );
}

#[tokio::test]
async fn hcp_5_4_3_a_dry_run_reports_and_changes_nothing() {
    let (exported, kept, _) = exported_from_a_seeded_provider().await;
    let h = Harness::new();
    let r = run(&h, json!({ "export": exported, "dryRun": true }))
        .await
        .unwrap();
    assert_valid(&r.response);
    assert_eq!(serde_json::to_value(&r.response).unwrap()["dryRun"], true);
    assert_eq!(outcome_of(&r, &kept).0, "imported");
    assert!(h.stores.entry(&EntryId::new(kept)).await.unwrap().is_none());
    assert!(h.stores.all_rules().await.unwrap().is_empty());
    assert!(h.stores.all_directives().await.unwrap().is_empty());
    assert!(h.index().await.is_empty(), "a dry run records nothing");
}

#[tokio::test]
async fn hcp_5_4_3_nothing_is_overwritten_a_duplicate_is_skipped() {
    let (exported, kept, _) = exported_from_a_seeded_provider().await;
    let h = Harness::new();
    run(&h, json!({ "export": exported.clone() }))
        .await
        .unwrap();

    // The same export again: an exact duplicate is skipped.
    let r = run(&h, json!({ "export": exported.clone() }))
        .await
        .unwrap();
    assert_eq!(outcome_of(&r, &kept).0, "skipped");

    // Other content under the held id is rejected, saying only that.
    let mut changed = exported;
    for e in changed["entries"].as_array_mut().unwrap() {
        if e["id"] == kept.as_str() {
            e["content"]["value"] = json!("Prefers to stand");
        }
    }
    let r = run(&h, json!({ "export": changed })).await.unwrap();
    let v = serde_json::to_value(&r.response).unwrap();
    assert_eq!(
        outcome_of(&r, &kept),
        (
            "rejected".to_owned(),
            Some("id held with different content".to_owned())
        )
    );
    assert!(!v.to_string().contains("aisle"), "never what is held");
    let held = h.stores.entry(&EntryId::new(kept)).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&held.write).unwrap()["content"]["value"],
        "Prefers an aisle seat"
    );
}

#[tokio::test]
async fn hcp_5_4_3_an_entry_this_provider_does_not_accept_is_rejected_the_rest_proceed() {
    let (mut exported, kept, _) = exported_from_a_seeded_provider().await;
    // The active entry, by its id: export orders entries by creation, then id,
    // so a position would pick the withdrawn one about half the time.
    let mut inferred = exported["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == kept.as_str())
        .unwrap()
        .clone();
    inferred["id"] = json!("urn:uuid:9f752f44-cf3e-469a-9def-a7253e13c969");
    inferred["assertion"]["declarationType"] = json!("model-inferred");
    exported["entries"].as_array_mut().unwrap().push(inferred);
    let h = Harness::new();
    let r = run(&h, json!({ "export": exported })).await.unwrap();
    let v = serde_json::to_value(&r.response).unwrap();
    let last = v["outcomes"].as_array().unwrap().last().unwrap();
    assert_eq!(last["outcome"], "rejected");
    assert!(
        last["reason"]
            .as_str()
            .unwrap()
            .starts_with("entry not accepted")
    );
    assert!(h.stores.entry(&EntryId::new(kept)).await.unwrap().is_some());
}

#[tokio::test]
async fn hcp_6_3_a_rule_with_neither_operators_nor_requires_refuses_the_whole_import() {
    let (mut exported, kept, _) = exported_from_a_seeded_provider().await;
    exported["rules"] = json!([{
        "ruleId": RULE_ID,
        "effect": "deny",
        "categories": ["health_context"],
        "setBy": "context-subject",
        "createdAt": "2026-09-14T18:20:00Z",
    }]);
    let h = Harness::new();
    let err = run(&h, json!({ "export": exported })).await.unwrap_err();
    assert!(matches!(err, HcpError::Malformed(_)));
    // All or nothing: no entry was loaded, nothing recorded.
    assert!(h.stores.entry(&EntryId::new(kept)).await.unwrap().is_none());
    assert!(h.index().await.is_empty());
}

#[tokio::test]
async fn hcp_4_2_1_a_category_map_replacement_is_recorded() {
    let (exported, kept, _) = exported_from_a_seeded_provider().await;
    let h = Harness::new();
    run(
        &h,
        json!({ "export": exported, "categoryMap": { "preferences": "general_preferences" } }),
    )
    .await
    .unwrap();
    let held = h
        .stores
        .entry(&EntryId::new(kept.clone()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.categories(), vec!["general_preferences".to_owned()]);
    let index = h.index().await;
    let row = index
        .iter()
        .find(|r| r.event.kind == HcpEventKind::ContextRecategorized)
        .expect("context.recategorized");
    let change = row.event.change.as_ref().unwrap();
    assert_eq!(change.from, Some(vec!["preferences".to_owned()]));
    assert_eq!(change.to, Some(vec!["general_preferences".to_owned()]));
    assert_eq!(
        row.event.entry_id.as_ref().map(EntryId::as_str),
        Some(kept.as_str())
    );
}

#[tokio::test]
async fn hcp_6_1_9_a_context_clients_token_is_refused() {
    let (exported, kept, _) = exported_from_a_seeded_provider().await;
    let h = Harness::new();
    let err = run(
        &h,
        json!({ "export": exported, "accessToken": "hcp_at_2b7f0c6e9d1a4e8b" }),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance)
    ));
    assert!(h.stores.entry(&EntryId::new(kept)).await.unwrap().is_none());
}

#[tokio::test]
async fn hcp_5_4_3_an_entry_whose_record_cannot_be_answered_is_rejected() {
    let (mut exported, kept, _) = exported_from_a_seeded_provider().await;
    for e in exported["entries"].as_array_mut().unwrap() {
        if e["id"] == kept.as_str() {
            let p = e["record"]["provenance"].as_object_mut().unwrap();
            p.remove("submittedByClient");
            p.remove("authorizedUnder");
        }
    }
    let h = Harness::new();
    let r = run(&h, json!({ "export": exported })).await.unwrap();
    let (outcome, reason) = outcome_of(&r, &kept);
    assert_eq!(outcome, "rejected");
    assert!(reason.unwrap().contains("not a complete HCP entry"));
    assert!(h.stores.entry(&EntryId::new(kept)).await.unwrap().is_none());
}

/// HCP 5.4.3: a `deleted` entry is never carried, so it is `skipped` before it
/// is checked at all: one that this provider would not accept either is
/// `skipped`, not `rejected`.
#[tokio::test]
async fn hcp_5_4_3_a_deleted_entry_is_skipped_before_it_is_checked() {
    let (mut exported, _, gone) = exported_from_a_seeded_provider().await;
    for e in exported["entries"].as_array_mut().unwrap() {
        if e["id"] == gone.as_str() {
            assert_eq!(e["record"]["status"], "deleted");
            e["assertion"]["declarationType"] = json!("model-inferred");
        }
    }
    let h = Harness::new();
    let r = run(&h, json!({ "export": exported })).await.unwrap();
    assert_eq!(outcome_of(&r, &gone), ("skipped".to_owned(), None));
}

/// HCP 5.4.2 against 5.4.3: an export taken before a hard delete, imported
/// after it into the same provider, never brings the erased entry back.
/// Nothing is held under its id to collide with, so only the erasure marker
/// stops it; the entry stays gone and its outcome says why.
#[tokio::test]
async fn hcp_5_4_2_an_import_never_reinstates_an_erased_entry() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Lives near the station", &["preferences"], now).await;
    let origin = admin_origin();
    let ctx = h.ctx(&origin, now);
    let ex: export::Payload = serde_json::from_value(json!({})).unwrap();
    let before = serde_json::to_value(VtaHcp.export(&ctx, &by(&origin), &ex).await.unwrap())
        .unwrap()["export"]
        .clone();

    let erase: crate::wire::entries_hard_delete::Payload =
        serde_json::from_value(json!({ "entryId": id.as_str() })).unwrap();
    VtaHcp
        .hard_delete_entry(&ctx, &by(&origin), &erase)
        .await
        .unwrap();

    let r = run(&h, json!({ "export": before })).await.unwrap();
    let (outcome, reason) = outcome_of(&r, id.as_str());
    assert_eq!(outcome, "rejected");
    assert!(reason.unwrap().contains("hard delete"));
    assert!(
        h.stores.entry(&id).await.unwrap().is_none(),
        "the erased entry is not reinstated"
    );
}

/// An imported entry's `id` becomes a segment of its store keys: NUL or
/// another control character in any one refuses the whole import, before
/// anything is written or recorded.
#[tokio::test]
async fn a_control_character_in_an_imported_entry_id_refuses_the_whole_import() {
    for bad in ["urn:uuid:bad\0id", "urn:uuid:bad\u{1b}id"] {
        let (mut exported, kept, _) = exported_from_a_seeded_provider().await;
        exported["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "id": bad }));
        let h = Harness::new();
        let err = run(&h, json!({ "export": exported })).await.unwrap_err();
        assert!(
            matches!(err, HcpError::Malformed(m) if m == crate::entry_ops::ENTRY_ID_NOT_KEY_SAFE),
            "{err:?}"
        );
        assert!(h.stores.entry(&EntryId::new(kept)).await.unwrap().is_none());
        assert!(h.index().await.is_empty());
    }
}
