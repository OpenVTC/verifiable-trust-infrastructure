//! `hcp/management-client/{get,set}` (the suite's questions 74 and 82): the
//! Management Client list, every rule of each action, the key history and
//! the provenance it decides, against the store and audit sink.

use std::sync::Arc;

use chrono::{Duration, Utc};
use serde_json::json;

use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::error::HcpError;
use crate::management_client::{
    self, Action, MAX_KEYS, SetOutcome, SetRequest, Source, Unresolved, compromised_at,
    withheld_by_compromise,
};
use crate::model::{
    ConfirmationRecord, Disposition, EntryAuthorRecord, EntryId, EntryRecord,
    ManagementClientRecord,
};
use crate::tests::{ADMIN, DeadSink, Harness, OTHER};

const THIRD: &str = "did:key:z6MkThird";

fn origin(issuer: &str) -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(issuer),
        Some(Vid::new(issuer)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

fn vids(dids: &[&str]) -> Vec<Vid> {
    dids.iter().map(|d| Vid::new(*d)).collect()
}

fn req(action: Action, did: &str) -> SetRequest {
    SetRequest::new(action, Vid::new(did))
}

async fn apply(
    h: &Harness,
    issuer: &str,
    configured: Option<&str>,
    candidates: &[&str],
    req: SetRequest,
) -> Result<SetOutcome, HcpError> {
    let o = origin(issuer);
    let ctx = h.ctx(&o, Utc::now());
    management_client::set(
        &ctx,
        configured,
        &vids(candidates),
        &req,
        &json!({ "id": "urn:uuid:request" }),
    )
    .await
}

async fn stored(h: &Harness) -> ManagementClientRecord {
    h.stores
        .management_client_for_update()
        .await
        .unwrap()
        .unwrap()
        .record
}

fn listed(o: &SetOutcome) -> Vec<&str> {
    o.keys.iter().map(|k| k.did.as_str()).collect()
}

const ALL: [&str; 3] = [ADMIN, OTHER, THIRD];

#[tokio::test]
async fn resolution_follows_config_store_sole_admin_none() {
    let h = Harness::new();
    let r = management_client::resolve(&h.stores, Some(THIRD), &vids(&[ADMIN]))
        .await
        .unwrap();
    assert_eq!(
        (r.primary.unwrap().as_str(), r.source),
        (THIRD, Source::Config)
    );
    assert_eq!(r.keys.len(), 1);
    assert!(r.keys[0].added_at.is_none());

    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN]))
        .await
        .unwrap();
    assert_eq!(
        (r.primary.unwrap().as_str(), r.source),
        (ADMIN, Source::SoleAdmin)
    );

    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN, OTHER]))
        .await
        .unwrap();
    assert_eq!(r.source, Source::None);
    assert_eq!(r.unresolved, Some(Unresolved::Ambiguous));
    assert!(matches!(
        r.require(),
        Err(HcpError::ManagementClientNotConfigured { ambiguous: true })
    ));
    let r = management_client::resolve(&h.stores, None, &[])
        .await
        .unwrap();
    assert!(matches!(
        r.require(),
        Err(HcpError::ManagementClientNotConfigured { ambiguous: false })
    ));

    apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER))
        .await
        .unwrap();
    apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    let r = management_client::resolve(&h.stores, None, &vids(&ALL))
        .await
        .unwrap();
    assert_eq!(r.source, Source::Store);
    assert_eq!(r.primary.as_ref().unwrap().as_str(), OTHER);
    let e = r.enrolled().unwrap();
    assert_eq!(e.listed, vids(&[OTHER, THIRD]));
    assert_eq!(e.person.as_str(), OTHER, "the first key set is the person");
}

/// A stored key no longer a candidate is not used; the first remaining key
/// is primary; dropping closes its period with no `removedBy`; with none
/// left, the sole admin applies.
#[tokio::test]
async fn stale_keys_are_ignored_then_dropped_with_their_period_closed() {
    let h = Harness::new();
    apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER))
        .await
        .unwrap();
    apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    // OTHER (the primary) stops being a candidate.
    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN, THIRD]))
        .await
        .unwrap();
    assert_eq!(r.primary.as_ref().unwrap().as_str(), THIRD);
    assert_eq!(r.dropped, vids(&[OTHER]));
    assert_eq!(stored(&h).await.keys.len(), 2, "a read leaves it");
    management_client::drop_stale(&h.stores, &r).await;
    let record = stored(&h).await;
    assert_eq!(record.keys.len(), 1);
    assert_eq!(record.primary.as_ref().unwrap().as_str(), THIRD);
    let closed = record
        .history
        .iter()
        .find(|p| p.did.as_str() == OTHER)
        .unwrap();
    assert!(closed.until.is_some() && closed.removed_by.is_none());

    // THIRD goes too: the sole admin applies, under the same person.
    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN]))
        .await
        .unwrap();
    assert_eq!(r.source, Source::SoleAdmin);
    assert_eq!(r.person.as_ref().unwrap().as_str(), OTHER);
    management_client::drop_stale(&h.stores, &r).await;
    let record = stored(&h).await;
    assert!(record.keys.is_empty() && record.primary.is_none());
    assert_eq!(record.history.len(), 2, "the history is kept");
}

#[tokio::test]
async fn set_rules_first_same_replacement_and_refusals() {
    let h = Harness::new();
    assert!(matches!(
        apply(&h, ADMIN, Some(THIRD), &ALL, req(Action::Set, OTHER)).await,
        Err(HcpError::ManagementClientFixed { current }) if current.as_str() == THIRD
    ));
    for action in [Action::Add, Action::Remove, Action::Primary] {
        assert!(matches!(
            apply(&h, ADMIN, Some(THIRD), &ALL, req(action, OTHER)).await,
            Err(HcpError::ManagementClientFixed { .. })
        ));
    }
    assert!(matches!(
        apply(&h, ADMIN, None, &[ADMIN], req(Action::Set, OTHER)).await,
        Err(HcpError::ManagementClientNotEligible)
    ));

    let first = apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER))
        .await
        .unwrap();
    assert!(first.changed);
    assert_eq!(listed(&first), [OTHER]);
    let same = apply(
        &h,
        ADMIN,
        None,
        &ALL,
        req(Action::Set, OTHER).replacing(true),
    )
    .await
    .unwrap();
    assert!(!same.changed);
    // A different admin cannot replace, with or without `replace`.
    for replace in [false, true] {
        assert!(matches!(
            apply(&h, ADMIN, None, &ALL, req(Action::Set, ADMIN).replacing(replace)).await,
            Err(HcpError::ManagementClientAlreadySet { current }) if current.as_str() == OTHER
        ));
    }
    apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    // A listed key replaces the list; the others leave with no removedBy.
    let replaced = apply(
        &h,
        THIRD,
        None,
        &ALL,
        req(Action::Set, ADMIN).replacing(true),
    )
    .await
    .unwrap();
    assert_eq!(listed(&replaced), [ADMIN]);
    assert_eq!(replaced.previous.as_ref().unwrap().as_str(), OTHER);
    assert_eq!(replaced.removed, vids(&[OTHER, THIRD]));
    let record = stored(&h).await;
    assert!(
        record
            .history
            .iter()
            .filter(|p| p.did.as_str() != ADMIN)
            .all(|p| p.until.is_some() && p.removed_by.is_none())
    );
}

#[tokio::test]
async fn add_rules() {
    let h = Harness::new();
    // With no list, an add is a first set.
    let first = apply(&h, ADMIN, None, &ALL, req(Action::Add, OTHER))
        .await
        .unwrap();
    assert_eq!(listed(&first), [OTHER]);
    assert_eq!(first.primary.as_str(), OTHER);
    // Only a listed key adds.
    assert!(matches!(
        apply(&h, ADMIN, None, &ALL, req(Action::Add, THIRD)).await,
        Err(HcpError::ManagementClientAlreadySet { current }) if current.as_str() == OTHER
    ));
    let added = apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    assert_eq!(listed(&added), [OTHER, THIRD]);
    assert_eq!(added.primary.as_str(), OTHER, "an added key is not primary");
    assert_eq!(added.keys[1].added_by.as_str(), OTHER);
    let again = apply(&h, THIRD, None, &ALL, req(Action::Add, OTHER))
        .await
        .unwrap();
    assert!(!again.changed);
    assert!(matches!(
        apply(
            &h,
            OTHER,
            None,
            &ALL,
            req(Action::Add, "did:key:z6MkNotAdmin")
        )
        .await,
        Err(HcpError::ManagementClientNotEligible)
    ));
}

#[tokio::test]
async fn add_refuses_past_max_keys() {
    let h = Harness::new();
    let many: Vec<String> = (0..=MAX_KEYS)
        .map(|i| format!("did:key:z6MkK{i}"))
        .collect();
    let all: Vec<&str> = many.iter().map(String::as_str).collect();
    apply(&h, all[0], None, &all, req(Action::Set, all[0]))
        .await
        .unwrap();
    for did in &all[1..MAX_KEYS] {
        apply(&h, all[0], None, &all, req(Action::Add, did))
            .await
            .unwrap();
    }
    assert!(matches!(
        apply(&h, all[0], None, &all, req(Action::Add, all[MAX_KEYS])).await,
        Err(HcpError::ManagementClientTooManyKeys { max_keys: MAX_KEYS })
    ));
    assert_eq!(
        HcpError::ManagementClientTooManyKeys { max_keys: MAX_KEYS }.refusal_details(),
        Some(json!({ "maxKeys": MAX_KEYS }))
    );
}

#[tokio::test]
async fn remove_rules_primary_moves_last_key_and_not_listed() {
    let h = Harness::new();
    apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER))
        .await
        .unwrap();
    assert!(matches!(
        apply(&h, OTHER, None, &ALL, req(Action::Remove, OTHER)).await,
        Err(HcpError::ManagementClientLastKey)
    ));
    apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    assert!(matches!(
        apply(&h, ADMIN, None, &ALL, req(Action::Remove, THIRD)).await,
        Err(HcpError::ManagementClientAlreadySet { .. })
    ));
    assert!(matches!(
        apply(&h, OTHER, None, &ALL, req(Action::Remove, ADMIN)).await,
        Err(HcpError::ManagementClientNotListed)
    ));
    // A key removes itself, the primary: the next key becomes primary.
    let removed = apply(&h, OTHER, None, &ALL, req(Action::Remove, OTHER))
        .await
        .unwrap();
    assert_eq!(listed(&removed), [THIRD]);
    assert_eq!(removed.primary.as_str(), THIRD);
    assert_eq!(removed.removed, vids(&[OTHER]));
    let record = stored(&h).await;
    let closed = record
        .history
        .iter()
        .find(|p| p.did.as_str() == OTHER)
        .unwrap();
    assert_eq!(closed.removed_by.as_ref().unwrap().as_str(), OTHER);
    assert!(closed.compromised_since.is_none());
    // Removed again: notListed.
    assert!(matches!(
        apply(&h, THIRD, None, &ALL, req(Action::Remove, OTHER)).await,
        Err(HcpError::ManagementClientNotListed)
    ));
}

#[tokio::test]
async fn primary_rules() {
    let h = Harness::new();
    apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER))
        .await
        .unwrap();
    apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    assert!(matches!(
        apply(&h, ADMIN, None, &ALL, req(Action::Primary, THIRD)).await,
        Err(HcpError::ManagementClientAlreadySet { .. })
    ));
    assert!(matches!(
        apply(&h, THIRD, None, &ALL, req(Action::Primary, ADMIN)).await,
        Err(HcpError::ManagementClientNotListed)
    ));
    let same = apply(&h, THIRD, None, &ALL, req(Action::Primary, OTHER))
        .await
        .unwrap();
    assert!(!same.changed);
    let moved = apply(&h, THIRD, None, &ALL, req(Action::Primary, THIRD))
        .await
        .unwrap();
    assert_eq!(moved.primary.as_str(), THIRD);
    assert_eq!(listed(&moved), [OTHER, THIRD], "the order is unchanged");
}

#[tokio::test]
async fn members_given_with_the_wrong_action_are_malformed() {
    let h = Harness::new();
    let now = Utc::now();
    for bad in [
        req(Action::Add, OTHER).replacing(false),
        req(Action::Set, OTHER).compromised(None),
        {
            let mut r = req(Action::Remove, OTHER);
            r.compromised_since = Some(now);
            r
        },
        req(Action::Remove, OTHER)
            .compromised(Some(now + Duration::hours(1)))
            .issued_at(Some(now)),
    ] {
        assert!(
            matches!(
                apply(&h, ADMIN, None, &ALL, bad.clone()).await,
                Err(HcpError::Malformed(_))
            ),
            "{bad:?}"
        );
    }
}

/// A compromise mark: from `from` where absent, raised to `from`, moved only
/// earlier; a key removed earlier can be marked later.
#[tokio::test]
async fn compromise_marks_move_only_earlier_and_reach_removed_keys() {
    let h = Harness::new();
    apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER))
        .await
        .unwrap();
    apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    apply(&h, OTHER, None, &ALL, req(Action::Remove, THIRD))
        .await
        .unwrap();
    let from = stored(&h)
        .await
        .history
        .iter()
        .find(|p| p.did.as_str() == THIRD)
        .unwrap()
        .from;
    let later = from + Duration::seconds(1);
    let marked = apply(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD)
            .compromised(Some(later))
            .issued_at(Some(later + Duration::hours(1))),
    )
    .await
    .unwrap();
    assert!(marked.changed && marked.removed.is_empty());
    let since = |r: &ManagementClientRecord| {
        r.history
            .iter()
            .find(|p| p.did.as_str() == THIRD)
            .unwrap()
            .compromised_since
    };
    assert_eq!(since(&stored(&h).await), Some(later));
    // An earlier mark moves it earlier, raised to `from`.
    apply(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD).compromised(Some(from - Duration::days(1))),
    )
    .await
    .unwrap();
    assert_eq!(since(&stored(&h).await), Some(from));
    // A later one never moves it back.
    apply(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD)
            .compromised(Some(later))
            .issued_at(Some(later + Duration::hours(1))),
    )
    .await
    .unwrap();
    assert_eq!(since(&stored(&h).await), Some(from));
    // A key never listed cannot be marked.
    assert!(matches!(
        apply(
            &h,
            OTHER,
            None,
            &ALL,
            req(Action::Remove, ADMIN).compromised(None)
        )
        .await,
        Err(HcpError::ManagementClientNotListed)
    ));
}

fn person_entry(key: &str, at: chrono::DateTime<Utc>) -> EntryRecord {
    let write = serde_json::from_value(json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Vegetarian" },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "person-input" } },
    }))
    .unwrap();
    EntryRecord::new(
        EntryId::new("urn:uuid:entry"),
        write,
        EntryAuthorRecord::Person {
            admin: Vid::new(key),
        },
        at,
    )
}

/// Provenance: a write by a key listed at the time counts after it leaves; a
/// write at or after a compromise mark is withheld until a key that is not
/// compromised confirms it; a write under no stored period counts.
#[tokio::test]
async fn provenance_follows_the_key_history() {
    let h = Harness::new();
    apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER))
        .await
        .unwrap();
    apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    let written = Utc::now();
    apply(&h, OTHER, None, &ALL, req(Action::Remove, THIRD))
        .await
        .unwrap();
    let history = stored(&h).await.history;
    let entry = person_entry(THIRD, written);
    assert!(
        !withheld_by_compromise(&history, &entry),
        "a removed key's earlier writes stay the person's"
    );
    let from = history
        .iter()
        .find(|p| p.did.as_str() == THIRD)
        .unwrap()
        .from;
    apply(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD).compromised(None),
    )
    .await
    .unwrap();
    let history = stored(&h).await.history;
    assert!(compromised_at(&history, &Vid::new(THIRD), from));
    assert!(withheld_by_compromise(&history, &entry));
    // A write before any stored period (config or sole admin) counts.
    assert!(!withheld_by_compromise(
        &history,
        &person_entry(THIRD, from - Duration::days(1))
    ));
    // A client's write is not the person's: never withheld for a mark.
    let mut client = entry.clone();
    client.author = EntryAuthorRecord::Client {
        client: Vid::new(THIRD),
        grant_id: crate::model::GrantId::new("urn:uuid:grant"),
    };
    assert!(!withheld_by_compromise(&history, &client));

    let confirm = |with: Option<&str>| ConfirmationRecord {
        disposition: Disposition::Confirmed,
        confirmed_by: "urn:person".into(),
        confirmed_at: Utc::now(),
        confirmed_with: with.map(Vid::new),
    };
    let mut settled = entry.clone();
    settled.confirmations.push(confirm(Some(THIRD)));
    assert!(
        withheld_by_compromise(&history, &settled),
        "the compromised key cannot settle its own write"
    );
    settled.confirmations.push(confirm(None));
    assert!(withheld_by_compromise(&history, &settled));
    settled.confirmations.push(confirm(Some(OTHER)));
    assert!(!withheld_by_compromise(&history, &settled));
}

/// Any key on the list governs, under one person anchor.
#[tokio::test]
async fn any_listed_key_is_the_management_client_under_one_person() {
    let h = Harness::new();
    apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER))
        .await
        .unwrap();
    apply(&h, OTHER, None, &ALL, req(Action::Add, THIRD))
        .await
        .unwrap();
    let e = management_client::resolve(&h.stores, None, &vids(&ALL))
        .await
        .unwrap()
        .enrolled()
        .unwrap();
    for key in [OTHER, THIRD] {
        let by = ManagementAuthority::from_listed_key(&origin(key), &e.listed, &e.person).unwrap();
        assert_eq!(by.admin().as_str(), key);
        assert_eq!(by.person().as_str(), OTHER);
    }
    assert!(ManagementAuthority::from_listed_key(&origin(ADMIN), &e.listed, &e.person).is_err());
}

#[tokio::test]
async fn a_change_whose_audit_row_fails_records_nothing() {
    let mut h = Harness::new();
    h.audit = Arc::new(DeadSink);
    assert!(matches!(
        apply(&h, ADMIN, None, &ALL, req(Action::Set, OTHER)).await,
        Err(HcpError::AuditUnavailable)
    ));
    assert!(
        h.stores
            .management_client_for_update()
            .await
            .unwrap()
            .is_none()
    );
}

/// The single-DID record the first `set` stored reads as a one-key list.
#[test]
fn the_single_did_record_migrates_to_a_one_key_list() {
    let old = json!({
        "did": OTHER,
        "setBy": ADMIN,
        "setAt": "2026-12-04T09:00:00Z",
        "request": { "id": "urn:uuid:old" },
    });
    let record: ManagementClientRecord = serde_json::from_value(old).unwrap();
    assert_eq!(record.keys.len(), 1);
    assert_eq!(record.primary.as_ref().unwrap().as_str(), OTHER);
    assert_eq!(record.person.as_str(), OTHER);
    assert_eq!(record.history.len(), 1);
    assert_eq!(record.history[0].added_by.as_str(), ADMIN);
    let round: ManagementClientRecord =
        serde_json::from_value(serde_json::to_value(&record).unwrap()).unwrap();
    assert_eq!(round, record);
}

#[test]
fn the_response_names_previous_and_removed_only_when_set() {
    let o = SetOutcome {
        primary: Vid::new(ADMIN),
        keys: ManagementClientRecord::first(
            Vid::new(ADMIN),
            Vid::new(ADMIN),
            Utc::now(),
            json!({}),
        )
        .keys,
        changed: true,
        previous: None,
        removed: Vec::new(),
    };
    let v = serde_json::to_value(o.clone().into_response().unwrap()).unwrap();
    assert!(v.get("previous").is_none() && v.get("removed").is_none());
    assert_eq!(v["changed"], true);
    let v = serde_json::to_value(
        SetOutcome {
            previous: Some(Vid::new(OTHER)),
            removed: vec![Vid::new(OTHER)],
            ..o
        }
        .into_response()
        .unwrap(),
    )
    .unwrap();
    assert_eq!(v["previous"], OTHER);
    assert_eq!(v["removed"], json!([OTHER]));
}
