//! `hcp/export` (HCP 5.4.1): the Management Client's export of the person's
//! context. Every response is validated against its pinned schema.

#![allow(deprecated)] // the superseded versions are still served and still tested.

use serde_json::{Value, json};
use std::time::SystemTime;

use crate::VtaHcp;
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::entry_ops_tests::{assert_valid, disclose, person_creates};
use crate::error::{HcpError, NotPermittedCause, RefusalCode};
use crate::events::{EventOutcome, HcpEventKind};
use crate::export::export_within;
use crate::provider::HcpProvider;
use crate::tests::{ADMIN, Harness, assert_permission_denied};
use crate::wire::{entries_revise_0_2, entries_withdraw_0_2, export};

fn admin_origin() -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

fn by(origin: &RequestOrigin) -> ManagementAuthority {
    ManagementAuthority::from_enrolled_admin(origin, &Vid::new(ADMIN)).unwrap()
}

fn body(v: Value) -> export::Payload {
    serde_json::from_value(v).unwrap()
}

fn exported_rows(h_index: &[crate::events::IndexRow]) -> Vec<&crate::events::IndexRow> {
    h_index
        .iter()
        .filter(|r| r.event.kind == HcpEventKind::ContextExported)
        .collect()
}

/// A person with two entries, one revised and one withdrawn, and a directive.
async fn seeded(h: &Harness, now: SystemTime) -> (String, String) {
    let kept = person_creates(h, "Prefers a window seat", &["preferences"], now).await;
    let gone = person_creates(h, "Allergic to peanuts", &["health_context"], now).await;
    let origin = admin_origin();
    let ctx = h.ctx(&origin, now);
    let by = by(&origin);
    // The Management Client's request names no token (0.2, question 56).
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
    let withdraw: entries_withdraw_0_2::Payload = serde_json::from_value(json!({
        "entryId": gone.as_str(), "reason": "Forget it.",
    }))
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
    (kept.as_str().to_owned(), gone.as_str().to_owned())
}

#[tokio::test]
async fn hcp_5_4_1_the_export_holds_every_entry_in_every_state_with_its_id() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (kept, gone) = seeded(&h, now).await;
    let origin = admin_origin();
    let r = VtaHcp
        .export(&h.ctx(&origin, now), &by(&origin), &body(json!({})))
        .await
        .unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    let e = &v["export"];
    assert_eq!(e["type"], "ContextExport");
    assert_eq!(e["schema"], "https://hcp.example/spec/export/2.0");
    assert_eq!(
        e["options"],
        json!({ "includeVersions": false, "includeAudit": false })
    );
    let entries = e["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let find = |id: &str| entries.iter().find(|x| x["id"] == id).unwrap();
    assert_eq!(find(&kept)["record"]["version"], 2, "the current version");
    assert_eq!(find(&kept)["record"]["status"], "active");
    assert_eq!(find(&gone)["record"]["status"], "deleted");
    assert_eq!(e["rules"], json!([]));
    assert_eq!(e["directives"].as_array().unwrap().len(), 1);
    // Not asked for, so absent.
    assert!(e.get("versions").is_none() && e.get("audit").is_none());
    // The person, by their own subject id, never the admin DID.
    assert_ne!(e["subject"]["id"], ADMIN);
    assert!(!v.to_string().contains("presented"));

    let index = h.index().await;
    let rows = exported_rows(&index);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event.outcome, EventOutcome::Success);
    let facts = rows[0].event.export.unwrap();
    assert!(!facts.exclude_deleted && !facts.include_versions && !facts.include_audit);
}

#[tokio::test]
async fn hcp_5_4_1_exclude_deleted_versions_and_audit_are_honoured() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (kept, _) = seeded(&h, now).await;
    let origin = admin_origin();
    let r = VtaHcp
        .export(
            &h.ctx(&origin, now),
            &by(&origin),
            &body(json!({ "excludeDeleted": true, "includeVersions": true, "includeAudit": true })),
        )
        .await
        .unwrap();
    assert_valid(&r);
    let e = serde_json::to_value(&r).unwrap()["export"].clone();
    assert_eq!(
        e["options"],
        json!({ "excludeDeleted": true, "includeVersions": true, "includeAudit": true })
    );
    let entries = e["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["id"], kept.as_str());
    let versions = e["versions"].as_array().unwrap();
    assert_eq!(
        versions.len(),
        1,
        "the one superseded version of the kept entry"
    );
    assert_eq!(versions[0]["id"], kept.as_str());
    assert_eq!(versions[0]["record"]["version"], 1);
    let audit = e["audit"].as_array().unwrap();
    let types: Vec<&str> = audit
        .iter()
        .map(|a| a["eventType"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"context.created") && types.contains(&"directive.set"));
    assert!(
        !types.contains(&"context.exported"),
        "the export's own event is recorded after it is built"
    );

    let index = h.index().await;
    let facts = exported_rows(&index)[0].event.export.unwrap();
    assert!(facts.exclude_deleted && facts.include_versions && facts.include_audit);
}

#[tokio::test]
async fn hcp_5_4_1_versions_asked_for_and_none_is_an_empty_array() {
    let h = Harness::new();
    let now = crate::clock::now();
    let origin = admin_origin();
    let r = VtaHcp
        .export(
            &h.ctx(&origin, now),
            &by(&origin),
            &body(json!({ "includeVersions": true })),
        )
        .await
        .unwrap();
    assert_valid(&r);
    let e = serde_json::to_value(&r).unwrap()["export"].clone();
    assert_eq!(e["versions"], json!([]));
    assert_eq!(e["entries"], json!([]));
    assert!(e.get("audit").is_none());
}

#[tokio::test]
async fn hcp_6_1_9_a_context_clients_token_never_exports() {
    let h = Harness::new();
    let now = crate::clock::now();
    let origin = admin_origin();
    // A DID-proven Management Client presenting a token that is not a
    // management token: the spine refuses it first; the provider refuses too.
    let err = VtaHcp
        .export(
            &h.ctx(&origin, now),
            &by(&origin),
            &body(json!({ "accessToken": "hcp_at_not_a_management_token" })),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance)
    ));
    assert_permission_denied(&err);
    let index = h.index().await;
    assert!(
        exported_rows(&index)
            .iter()
            .all(|r| r.event.outcome == EventOutcome::Denied)
    );
}

#[tokio::test]
async fn export_size_a_too_large_export_is_refused_whole_and_records_nothing() {
    let h = Harness::new();
    let now = crate::clock::now();
    person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let origin = admin_origin();
    let err = export_within(&h.ctx(&origin, now), &by(&origin), &body(json!({})), 256)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::ExportTooLarge));
    let uri = <export::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    let RefusalCode::Declared(code) = err.refusal(uri).code() else {
        panic!("hcp/export:tooLarge is declared");
    };
    assert_eq!(code.code, "hcp/export:tooLarge");
    assert!(exported_rows(&h.index().await).is_empty());
}

#[tokio::test]
async fn hcp_5_4_1_an_export_carries_no_token_or_token_hash() {
    let h = Harness::new();
    let now = crate::clock::now();
    person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let grant = crate::tests::issue(&h, "t-export", now).await;
    disclose(&h, &grant, "seat", now).await;
    let origin = admin_origin();
    let r = VtaHcp
        .export(
            &h.ctx(&origin, now),
            &by(&origin),
            &body(json!({ "includeVersions": true, "includeAudit": true })),
        )
        .await
        .unwrap();
    assert_valid(&r);
    let text = serde_json::to_string(&r).unwrap();
    assert!(!text.contains(grant.token.expose()));
    assert!(!text.contains(&grant.token.hash().to_hex()));
}
