//! `hcp/management-client/{get,set}` (the suite's questions 74 and 82): the
//! Management Client list, every rule of each action, the key history and
//! the provenance it decides, against the store and audit sink.

use std::sync::Arc;

use serde_json::json;
use std::time::{Duration, SystemTime};

use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::error::HcpError;
use crate::management_client::{
    self, Action, DueOutcome, LapseReason, MAX_KEYS, MAX_PENDING_REMOVALS, RemovalEvent,
    RemovalEventKind, SetOutcome, SetRequest, Source, Unresolved, compromised_at,
    withheld_by_compromise,
};
use crate::model::{
    ConfirmationRecord, Disposition, EntryAuthorRecord, EntryId, EntryRecord,
    ManagementClientRecord, RemovalNoticeDelivery, RemovalNoticeState,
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

/// The default removal delay (trust-tasks-tf #1506).
const DELAY: Duration = Duration::from_hours(24);

async fn apply(
    h: &Harness,
    issuer: &str,
    configured: Option<&str>,
    candidates: &[&str],
    req: SetRequest,
) -> Result<SetOutcome, HcpError> {
    apply_at(h, issuer, configured, candidates, req, crate::clock::now()).await
}

/// [`apply`] on the test clock: the request is received at `now`.
async fn apply_at(
    h: &Harness,
    issuer: &str,
    configured: Option<&str>,
    candidates: &[&str],
    req: SetRequest,
    now: SystemTime,
) -> Result<SetOutcome, HcpError> {
    let o = origin(issuer);
    let ctx = h.ctx(&o, now);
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

/// The sweep's pass at `now`, with `candidates` the admins unrestricted in
/// scope then.
async fn due(h: &Harness, candidates: &[&str], now: SystemTime) -> DueOutcome {
    due_configured(h, None, candidates, now).await
}

/// [`due`] with `[hcp] management_client` set to `configured`.
async fn due_configured(
    h: &Harness,
    configured: Option<&str>,
    candidates: &[&str],
    now: SystemTime,
) -> DueOutcome {
    management_client::apply_due(
        &h.stores,
        &h.audit,
        configured,
        &vids(candidates),
        &h.policy,
        now,
    )
    .await
    .unwrap()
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
    let _ = management_client::drop_stale(&h.stores, &r).await;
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
    let _ = management_client::drop_stale(&h.stores, &r).await;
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
    // A listed key may not replace the list while other keys are listed:
    // that would take them off past the removal delay (#1506).
    assert!(matches!(
        apply(
            &h,
            THIRD,
            None,
            &ALL,
            req(Action::Set, ADMIN).replacing(true)
        )
        .await,
        Err(HcpError::ManagementClientOtherKeysListed)
    ));
    // OTHER leaves by itself; THIRD, now alone, replaces the list, and any
    // pending removal is cancelled.
    apply(&h, OTHER, None, &ALL, req(Action::Remove, OTHER))
        .await
        .unwrap();
    apply(
        &h,
        THIRD,
        None,
        &ALL,
        req(Action::Remove, OTHER).compromised(None),
    )
    .await
    .unwrap();
    assert_eq!(stored(&h).await.pending.len(), 1);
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
    assert_eq!(replaced.previous.as_ref().unwrap().as_str(), THIRD);
    assert_eq!(replaced.removed, vids(&[THIRD]));
    assert!(replaced.pending.is_empty());
    let record = stored(&h).await;
    assert!(
        record.pending.is_empty(),
        "a replacement cancels every pending removal"
    );
    let third = record
        .history
        .iter()
        .find(|p| p.did.as_str() == THIRD)
        .unwrap();
    assert!(third.until.is_some() && third.removed_by.is_none());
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
    let now = crate::clock::now();
    for bad in [
        req(Action::Add, OTHER).replacing(false),
        req(Action::Set, OTHER).compromised(None),
        {
            let mut r = req(Action::Remove, OTHER);
            r.compromised_since = Some(now);
            r
        },
        req(Action::Remove, OTHER)
            .compromised(Some(now + Duration::from_hours(1)))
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
/// earlier; a key removed earlier can be marked later, each mark waiting the
/// removal delay (#1506).
#[tokio::test]
async fn compromise_marks_move_only_earlier_and_reach_removed_keys() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    // THIRD leaves by itself, at once.
    apply_at(&h, THIRD, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
    let from = stored(&h)
        .await
        .history
        .iter()
        .find(|p| p.did.as_str() == THIRD)
        .unwrap()
        .from;
    let since = |r: &ManagementClientRecord| {
        r.history
            .iter()
            .find(|p| p.did.as_str() == THIRD)
            .unwrap()
            .compromised_since
    };
    let later = from + Duration::from_secs(1);
    let t1 = t0 + Duration::from_hours(1);
    let marked = apply_at(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD).compromised(Some(later)),
        t1,
    )
    .await
    .unwrap();
    assert!(marked.changed && marked.removed.is_empty());
    assert_eq!(marked.pending.len(), 1);
    assert_eq!(since(&stored(&h).await), None, "a mark waits the delay");
    assert_eq!(due(&h, &ALL, t1 + DELAY).await.applied, 1);
    assert_eq!(since(&stored(&h).await), Some(later));
    // An earlier mark moves it earlier, raised to `from`.
    let t2 = t1 + DELAY;
    apply_at(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD).compromised(Some(from - Duration::from_hours(24))),
        t2,
    )
    .await
    .unwrap();
    due(&h, &ALL, t2 + DELAY).await;
    assert_eq!(since(&stored(&h).await), Some(from));
    // A later one never moves it back.
    let t3 = t2 + DELAY;
    apply_at(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD).compromised(Some(later)),
        t3,
    )
    .await
    .unwrap();
    due(&h, &ALL, t3 + DELAY).await;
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

fn person_entry(key: &str, at: SystemTime) -> EntryRecord {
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
    let t0 = crate::clock::now();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    let written = t0 + Duration::from_mins(1);
    apply_at(&h, OTHER, None, &ALL, req(Action::Remove, THIRD), written)
        .await
        .unwrap();
    // While the removal is pending THIRD is still listed and writes for the
    // person.
    let during = written + Duration::from_hours(1);
    assert!(!withheld_by_compromise(
        &stored(&h).await.history,
        &person_entry(THIRD, during)
    ));
    assert_eq!(due(&h, &ALL, written + DELAY).await.applied, 1);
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
    let asked = written + DELAY + Duration::from_hours(1);
    apply_at(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD).compromised(None),
        asked,
    )
    .await
    .unwrap();
    assert!(
        !withheld_by_compromise(&stored(&h).await.history, &entry),
        "the mark has no effect while pending"
    );
    due(&h, &ALL, asked + DELAY).await;
    let history = stored(&h).await.history;
    assert!(compromised_at(&history, &Vid::new(THIRD), from));
    assert!(withheld_by_compromise(&history, &entry));
    assert!(
        withheld_by_compromise(&history, &person_entry(THIRD, during)),
        "a write made while the removal was pending falls under the mark"
    );
    // A write before any stored period (config or sole admin) counts.
    assert!(!withheld_by_compromise(
        &history,
        &person_entry(THIRD, from - Duration::from_hours(24))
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
        confirmed_at: crate::clock::now(),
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
            crate::clock::now(),
            json!({}),
        )
        .keys,
        changed: true,
        previous: None,
        removed: Vec::new(),
        pending: Vec::new(),
        events: Vec::new(),
    };
    let v = serde_json::to_value(o.clone().into_response().unwrap()).unwrap();
    assert!(v.get("previous").is_none() && v.get("removed").is_none());
    assert!(v.get("pendingRemovals").is_none());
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

// ---- removal delay (trust-tasks-tf #1506) -------------------------------------

/// Removing another key is pending for the delay, the list unchanged; a
/// second request is `removalPending` with `effectiveAt`; any listed key, the
/// target included, cancels it; a second cancel is `noPendingRemoval`; it
/// takes effect at `effectiveAt`, not a second before, with `until` its
/// `effectiveAt` and `removedBy` its requester.
#[tokio::test]
async fn removing_another_key_waits_the_delay_and_any_listed_key_cancels() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    let asked = apply_at(&h, OTHER, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
    assert!(asked.changed && asked.removed.is_empty());
    assert_eq!(listed(&asked), [OTHER, THIRD], "the list is unchanged");
    assert_eq!(asked.pending.len(), 1);
    assert_eq!(asked.pending[0].requested_by.as_str(), OTHER);
    assert_eq!(asked.pending[0].effective_at, t0 + DELAY);
    let v = serde_json::to_value(asked.clone().into_response().unwrap()).unwrap();
    assert_eq!(v["pendingRemovals"][0]["did"], THIRD);
    assert_eq!(v["pendingRemovals"][0]["compromised"], false);

    let again = apply_at(&h, THIRD, None, &ALL, req(Action::Remove, THIRD), t0).await;
    let Err(e @ HcpError::ManagementClientRemovalPending { effective_at }) = again else {
        panic!("{again:?}");
    };
    assert_eq!(effective_at, t0 + DELAY);
    assert!(e.refusal_details().unwrap()["effectiveAt"].is_string());
    // An admin not on the list cannot cancel.
    assert!(matches!(
        apply_at(&h, ADMIN, None, &ALL, req(Action::CancelRemoval, THIRD), t0).await,
        Err(HcpError::ManagementClientAlreadySet { .. })
    ));
    // The target cancels it.
    let cancelled = apply_at(&h, THIRD, None, &ALL, req(Action::CancelRemoval, THIRD), t0)
        .await
        .unwrap();
    assert!(cancelled.changed && cancelled.pending.is_empty());
    assert!(matches!(
        apply_at(&h, THIRD, None, &ALL, req(Action::CancelRemoval, THIRD), t0).await,
        Err(HcpError::ManagementClientNoPendingRemoval)
    ));

    let t1 = t0 + Duration::from_hours(2);
    apply_at(&h, OTHER, None, &ALL, req(Action::Remove, THIRD), t1)
        .await
        .unwrap();
    assert_eq!(
        due(&h, &ALL, t1 + DELAY - Duration::from_secs(1)).await,
        DueOutcome::default()
    );
    assert_eq!(stored(&h).await.keys.len(), 2, "never applied early");
    assert_eq!(due(&h, &ALL, t1 + DELAY).await.applied, 1);
    let record = stored(&h).await;
    assert_eq!(record.keys.len(), 1);
    assert!(record.pending.is_empty());
    let closed = record
        .history
        .iter()
        .find(|p| p.did.as_str() == THIRD)
        .unwrap();
    assert_eq!(closed.until, Some(t1 + DELAY));
    assert_eq!(closed.removed_by.as_ref().unwrap().as_str(), OTHER);
}

/// A due removal whose audit row cannot be written is not applied, and stays
/// pending for the next pass (VTI-AUD-003).
#[tokio::test]
async fn a_due_removal_whose_audit_row_fails_is_not_applied() {
    let mut h = Harness::new();
    let t0 = crate::clock::now();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
    h.audit = Arc::new(DeadSink);
    assert!(matches!(
        management_client::apply_due(
            &h.stores,
            &h.audit,
            None,
            &vids(&ALL),
            &h.policy,
            t0 + DELAY
        )
        .await,
        Err(HcpError::AuditUnavailable)
    ));
    let record = stored(&h).await;
    assert_eq!((record.keys.len(), record.pending.len()), (2, 1));
}

/// An audit sink that keeps each row's outcome.
#[derive(Default)]
struct Outcomes(std::sync::Mutex<Vec<String>>);

#[async_trait::async_trait]
impl vta_audit::AuditSink for Outcomes {
    async fn record(
        &self,
        row: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
    ) -> Result<(), vti_common::error::AppError> {
        self.0.lock().unwrap().push(row.outcome.clone());
        Ok(())
    }
}

/// Two sweeps racing over one due removal write its audit row once, and
/// apply it once (#3034 follow-up).
#[tokio::test]
async fn racing_sweeps_audit_a_due_removal_once() {
    let mut h = Harness::new();
    let t0 = crate::clock::now();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
    let sink = Arc::new(Outcomes::default());
    h.audit = sink.clone();
    let candidates = vids(&ALL);
    let (a, b) = tokio::join!(
        management_client::apply_due(
            &h.stores,
            &h.audit,
            None,
            &candidates,
            &h.policy,
            t0 + DELAY
        ),
        management_client::apply_due(
            &h.stores,
            &h.audit,
            None,
            &candidates,
            &h.policy,
            t0 + DELAY
        ),
    );
    assert_eq!(a.unwrap().applied + b.unwrap().applied, 1);
    let rows = sink.0.lock().unwrap().clone();
    assert_eq!(rows, vec!["removalApplied".to_owned()]);
    assert_eq!(stored(&h).await.keys.len(), 1);
}

/// A key removing itself leaves at once, and the removals it asked for
/// lapse; `lastKey` counts pending removals; a pending removal lapses where
/// its requester is no longer listed when it falls due.
#[tokio::test]
async fn self_removal_is_immediate_and_pending_removals_lapse() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
    // OTHER leaving too would empty the list once THIRD's removal applied.
    assert!(matches!(
        apply_at(&h, OTHER, None, &ALL, req(Action::Remove, OTHER), t0).await,
        Err(HcpError::ManagementClientLastKey)
    ));
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, ADMIN), t0)
        .await
        .unwrap();
    let left = apply_at(&h, OTHER, None, &ALL, req(Action::Remove, OTHER), t0)
        .await
        .unwrap();
    assert_eq!(left.removed, vids(&[OTHER]));
    assert_eq!(listed(&left), [THIRD, ADMIN]);
    assert_eq!(left.primary.as_str(), THIRD);
    assert!(
        left.pending.is_empty(),
        "the removals OTHER asked for lapse"
    );

    // THIRD asks to remove ADMIN, then stops being an unrestricted admin: the
    // removal lapses when due.
    apply_at(&h, THIRD, None, &ALL, req(Action::Remove, ADMIN), t0)
        .await
        .unwrap();
    let out = due(&h, &[ADMIN, OTHER], t0 + DELAY).await;
    assert_eq!((out.applied, out.lapsed), (0, 1));
    let record = stored(&h).await;
    assert!(record.lists(&Vid::new(ADMIN)) && record.pending.is_empty());
}

/// A pending removal whose target leaves first ends, unless it carries a
/// mark, which waits as a mark on the former key and applies when due.
#[tokio::test]
async fn a_mark_survives_its_target_leaving_and_a_plain_removal_does_not() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, ADMIN), t0)
        .await
        .unwrap();
    apply_at(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD).compromised(None),
        t0,
    )
    .await
    .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Remove, ADMIN), t0)
        .await
        .unwrap();
    // Both targets stop being candidates and are dropped.
    let r = management_client::resolve(&h.stores, None, &vids(&[OTHER]))
        .await
        .unwrap();
    let _ = management_client::drop_stale(&h.stores, &r).await;
    let record = stored(&h).await;
    assert_eq!(record.pending.len(), 1, "the plain removal ended");
    assert_eq!(record.pending[0].did.as_str(), THIRD);
    let out = due(&h, &[OTHER], t0 + DELAY).await;
    assert_eq!(out.applied, 1);
    let third = stored(&h)
        .await
        .history
        .into_iter()
        .find(|p| p.did.as_str() == THIRD)
        .unwrap();
    assert!(third.compromised_since.is_some());
    assert!(third.removed_by.is_none(), "it left by being dropped");
}

/// At most `maxPendingRemovals` pending at once.
#[tokio::test]
async fn pending_removals_are_bounded() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    let many: Vec<String> = (0..MAX_KEYS + 2)
        .map(|i| format!("did:key:z6MkP{i}"))
        .collect();
    let all: Vec<&str> = many.iter().map(String::as_str).collect();
    apply_at(&h, all[0], None, &all, req(Action::Set, all[0]), t0)
        .await
        .unwrap();
    // Two former keys, each added then leaving by itself.
    for former in &all[MAX_KEYS..] {
        apply_at(&h, all[0], None, &all, req(Action::Add, former), t0)
            .await
            .unwrap();
        apply_at(&h, former, None, &all, req(Action::Remove, former), t0)
            .await
            .unwrap();
    }
    for did in &all[1..MAX_KEYS] {
        apply_at(&h, all[0], None, &all, req(Action::Add, did), t0)
            .await
            .unwrap();
    }
    for did in &all[1..MAX_KEYS] {
        apply_at(&h, all[0], None, &all, req(Action::Remove, did), t0)
            .await
            .unwrap();
    }
    apply_at(
        &h,
        all[0],
        None,
        &all,
        req(Action::Remove, all[MAX_KEYS]).compromised(None),
        t0,
    )
    .await
    .unwrap();
    assert_eq!(stored(&h).await.pending.len(), MAX_PENDING_REMOVALS);
    let refused = apply_at(
        &h,
        all[0],
        None,
        &all,
        req(Action::Remove, all[MAX_KEYS + 1]).compromised(None),
        t0,
    )
    .await;
    assert!(matches!(
        refused,
        Err(HcpError::ManagementClientTooManyPendingRemovals {
            max_pending_removals: MAX_PENDING_REMOVALS
        })
    ));
    assert_eq!(
        refused.unwrap_err().refusal_details(),
        Some(json!({ "maxPendingRemovals": MAX_PENDING_REMOVALS }))
    );
}

/// With no stored list, only the sole admin cancels or asks for a mark on a
/// former key; a sweep with nothing due changes nothing.
#[tokio::test]
async fn with_no_stored_list_only_the_sole_admin_acts_on_pending_removals() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    assert_eq!(due(&h, &[ADMIN], t0).await, DueOutcome::default());
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN]))
        .await
        .unwrap();
    let _ = management_client::drop_stale(&h.stores, &r).await;
    assert!(matches!(
        apply_at(
            &h,
            OTHER,
            None,
            &[ADMIN],
            req(Action::CancelRemoval, OTHER),
            t0
        )
        .await,
        Err(HcpError::ManagementClientAlreadySet { .. })
    ));
    assert!(matches!(
        apply_at(
            &h,
            ADMIN,
            None,
            &[ADMIN],
            req(Action::CancelRemoval, OTHER),
            t0
        )
        .await,
        Err(HcpError::ManagementClientNoPendingRemoval)
    ));
    let marked = apply_at(
        &h,
        ADMIN,
        None,
        &[ADMIN],
        req(Action::Remove, OTHER).compromised(None),
        t0,
    )
    .await
    .unwrap();
    assert_eq!(marked.primary.as_str(), ADMIN);
    assert_eq!(marked.pending.len(), 1);
    assert_eq!(due(&h, &[ADMIN], t0 + DELAY).await.applied, 1);
    assert!(stored(&h).await.history[0].compromised_since.is_some());
}

/// Two keys listed (OTHER primary, THIRD), and OTHER's removal of THIRD
/// pending from `t0`.
async fn removal_pending(h: &Harness, t0: SystemTime) {
    apply_at(h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    apply_at(h, OTHER, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
}

/// While `[hcp] management_client` names the Management Client, the sweep
/// holds a pending removal, due or not, and applies none; `get` still
/// reports it, as stored, and the former keys.
#[tokio::test]
async fn under_config_a_due_removal_is_held_not_applied_and_still_reported() {
    let mut h = Harness::new();
    let t0 = crate::clock::now();
    removal_pending(&h, t0).await;
    // A former key, so `formerKeys` has something to report.
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, ADMIN), t0)
        .await
        .unwrap();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Remove, ADMIN), t0)
        .await
        .unwrap();
    let sink = Arc::new(Outcomes::default());
    h.audit = sink.clone();

    let held = due_configured(&h, Some(ADMIN), &ALL, t0 + DELAY * 2).await;
    assert_eq!(held.held, 1, "{held:?}");
    assert_eq!((held.applied, held.lapsed), (0, 0));
    let record = stored(&h).await;
    assert_eq!(record.keys.len(), 2, "never applied under config");
    assert_eq!(record.pending.len(), 1);
    assert_eq!(record.pending[0].held_since, Some(t0 + DELAY * 2));
    assert_eq!(record.pending[0].effective_at, t0 + DELAY, "kept as stored");
    // A second pass under config changes nothing and writes no row.
    assert_eq!(
        due_configured(&h, Some(ADMIN), &ALL, t0 + DELAY * 3).await,
        DueOutcome::default()
    );
    assert_eq!(stored(&h).await.keys.len(), 2);
    assert_eq!(*sink.0.lock().unwrap(), ["removalHeld"]);

    let r = management_client::resolve(&h.stores, Some(ADMIN), &vids(&ALL))
        .await
        .unwrap();
    assert_eq!(r.source, Source::Config);
    assert_eq!(r.pending.len(), 1);
    let pending = management_client::pending_json(&r.pending);
    assert_eq!(pending[0]["did"], THIRD);
    assert_eq!(pending[0]["effectiveAt"], json!(at(t0 + DELAY)));
    let former = management_client::former_keys_json(&r.former);
    assert_eq!(former[0]["did"], ADMIN, "{former}");
}

fn at(t: SystemTime) -> String {
    crate::clock::secs(t)
}

/// Once the configuration no longer names one, a held removal waits a fresh
/// removal delay from the first pass without it, then applies.
#[tokio::test]
async fn after_config_a_held_removal_waits_a_fresh_delay_then_applies() {
    let mut h = Harness::new();
    let t0 = crate::clock::now();
    removal_pending(&h, t0).await;
    due_configured(&h, Some(ADMIN), &ALL, t0 + DELAY).await;
    let sink = Arc::new(Outcomes::default());
    h.audit = sink.clone();

    let t1 = t0 + DELAY * 3;
    let resumed = due(&h, &ALL, t1).await;
    assert_eq!(resumed.resumed, 1, "{resumed:?}");
    assert_eq!((resumed.applied, resumed.lapsed), (0, 0));
    let record = stored(&h).await;
    assert_eq!(record.keys.len(), 2, "not applied on release");
    assert_eq!(record.pending[0].effective_at, t1 + DELAY);
    assert_eq!(record.pending[0].held_since, None);

    assert_eq!(
        due(&h, &ALL, t1 + DELAY - Duration::from_secs(1)).await,
        DueOutcome::default()
    );
    assert_eq!(stored(&h).await.keys.len(), 2, "never applied early");
    assert_eq!(due(&h, &ALL, t1 + DELAY).await.applied, 1);
    let record = stored(&h).await;
    assert_eq!(listed_dids(&record), [OTHER]);
    assert!(record.pending.is_empty());
    assert_eq!(
        *sink.0.lock().unwrap(),
        ["removalResumed", "removalApplied"]
    );
}

fn listed_dids(record: &ManagementClientRecord) -> Vec<&str> {
    record.keys.iter().map(|k| k.did.as_str()).collect()
}

/// In the fresh delay after the configuration is gone, a listed key cancels
/// a held removal, and nothing applies.
#[tokio::test]
async fn after_config_a_listed_key_cancels_a_released_removal() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    removal_pending(&h, t0).await;
    due_configured(&h, Some(ADMIN), &ALL, t0 + DELAY).await;
    let t1 = t0 + DELAY * 2;
    assert_eq!(due(&h, &ALL, t1).await.resumed, 1);
    let cancelled = apply_at(
        &h,
        THIRD,
        None,
        &ALL,
        req(Action::CancelRemoval, THIRD),
        t1 + Duration::from_hours(1),
    )
    .await
    .unwrap();
    assert!(cancelled.changed && cancelled.pending.is_empty());
    assert_eq!(due(&h, &ALL, t1 + DELAY).await, DueOutcome::default());
    assert_eq!(listed_dids(&stored(&h).await), [OTHER, THIRD]);
}

/// Under config, the key history still decides provenance: a write by a key
/// marked compromised from before it stays withheld.
#[tokio::test]
async fn under_config_the_key_history_still_decides_provenance() {
    let h = Harness::new();
    let t0 = crate::clock::now() - Duration::from_hours(240);
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    apply_at(
        &h,
        OTHER,
        None,
        &ALL,
        req(Action::Remove, THIRD).compromised(Some(t0)),
        t0,
    )
    .await
    .unwrap();
    assert_eq!(due(&h, &ALL, t0 + DELAY).await.applied, 1);
    // The configuration now names the Management Client.
    let r = management_client::resolve(&h.stores, Some(ADMIN), &vids(&ALL))
        .await
        .unwrap();
    assert_eq!(r.source, Source::Config);
    let history = management_client::key_history(&h.stores).await.unwrap();
    let entry = person_entry(THIRD, t0 + Duration::from_hours(1));
    assert!(withheld_by_compromise(&history, &entry));
    let sound = person_entry(OTHER, t0 + Duration::from_hours(1));
    assert!(!withheld_by_compromise(&history, &sound));
}

/// With no key in effect (`none`: several candidates, none set), `remove`,
/// `primary` and `cancelRemoval` are `notListed`: no key is on a list to
/// act. The sole admin's acts are unchanged.
#[tokio::test]
async fn under_none_remove_primary_and_cancel_removal_are_not_listed() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    for action in [Action::Remove, Action::Primary, Action::CancelRemoval] {
        let refused = apply_at(&h, ADMIN, None, &ALL, req(action, OTHER), t0).await;
        assert!(
            matches!(refused, Err(HcpError::ManagementClientNotListed)),
            "{action:?}: {refused:?}"
        );
    }
    // A stored list whose keys are all stale is `none` too.
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, THIRD), t0)
        .await
        .unwrap();
    for action in [Action::Remove, Action::Primary, Action::CancelRemoval] {
        let refused = apply_at(&h, ADMIN, None, &[ADMIN, OTHER], req(action, THIRD), t0).await;
        assert!(
            matches!(refused, Err(HcpError::ManagementClientNotListed)),
            "{action:?}: {refused:?}"
        );
    }
    // soleAdmin: another admin is still `alreadySet`, naming the sole one.
    let other = apply_at(&h, OTHER, None, &[ADMIN], req(Action::Primary, OTHER), t0).await;
    let Err(HcpError::ManagementClientAlreadySet { current }) = other else {
        panic!("{other:?}");
    };
    assert_eq!(current.as_str(), ADMIN);
}

// ---- removal notices (`hcp/management-client/removal-notice`) --------------

/// The sweep's pass at `now`, with the events it recorded.
async fn due_events(
    h: &Harness,
    configured: Option<&str>,
    candidates: &[&str],
    now: SystemTime,
) -> Vec<RemovalEvent> {
    management_client::apply_due_with_events(
        &h.stores,
        &h.audit,
        configured,
        &vids(candidates),
        &h.policy,
        now,
    )
    .await
    .unwrap()
    .1
}

fn told(e: &RemovalEvent) -> Vec<&str> {
    e.recipients.iter().map(Vid::as_str).collect()
}

/// A request and its cancel are each one event, told to every listed key
/// and the target; the payload names the removal as `get` reports it.
#[tokio::test]
async fn a_requested_and_a_cancelled_removal_are_each_one_event_to_the_keys_and_target() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, OTHER), t0)
        .await
        .unwrap();
    let added = apply_at(&h, OTHER, None, &ALL, req(Action::Add, THIRD), t0)
        .await
        .unwrap();
    assert!(added.events.is_empty(), "an add is no removal event");
    let asked = apply_at(&h, OTHER, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
    let [e] = asked.events.as_slice() else {
        panic!("{:?}", asked.events);
    };
    assert_eq!(e.kind, RemovalEventKind::Requested);
    assert_eq!(told(e), [OTHER, THIRD]);
    let v = e.payload("urn:uuid:n1");
    assert_eq!(v["noticeId"], "urn:uuid:n1");
    assert_eq!(v["event"], "requested");
    assert_eq!(v["occurredAt"], json!(at(t0)));
    assert_eq!(v["removal"]["did"], THIRD);
    assert_eq!(v["removal"]["requestedBy"], OTHER);
    assert_eq!(v["removal"]["effectiveAt"], json!(at(t0 + DELAY)));
    assert!(v.get("cancelledBy").is_none() && v.get("lapseReason").is_none());
    assert!(
        v.get("keys").is_none(),
        "the notice does not carry the list"
    );

    let t1 = t0 + Duration::from_hours(1);
    let cancelled = apply_at(&h, THIRD, None, &ALL, req(Action::CancelRemoval, THIRD), t1)
        .await
        .unwrap();
    let [e] = cancelled.events.as_slice() else {
        panic!("{:?}", cancelled.events);
    };
    assert_eq!(e.kind, RemovalEventKind::Cancelled);
    assert_eq!(told(e), [OTHER, THIRD]);
    let v = e.payload("urn:uuid:n2");
    assert_eq!(v["event"], "cancelled");
    assert_eq!(v["cancelledBy"], THIRD);
    assert_eq!(v["occurredAt"], json!(at(t1)));

    // A refused request records nothing and has no event.
    assert!(
        apply_at(&h, THIRD, None, &ALL, req(Action::CancelRemoval, THIRD), t1)
            .await
            .is_err()
    );
}

/// A replacement of the list cancels what was pending; a requester that
/// removes itself lapses its removals (`requesterNotListed`).
#[tokio::test]
async fn a_replacement_cancels_and_a_requester_leaving_lapses() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    removal_pending(&h, t0).await;
    apply_at(&h, OTHER, None, &ALL, req(Action::Add, ADMIN), t0)
        .await
        .unwrap();
    let left = apply_at(&h, OTHER, None, &ALL, req(Action::Remove, OTHER), t0)
        .await
        .unwrap();
    let [e] = left.events.as_slice() else {
        panic!("{:?}", left.events);
    };
    assert_eq!(e.kind, RemovalEventKind::Lapsed);
    assert_eq!(e.lapse_reason, Some(LapseReason::RequesterNotListed));
    assert_eq!(told(e), [THIRD, ADMIN]);
    assert_eq!(e.payload("urn:uuid:n")["lapseReason"], "requesterNotListed");

    // THIRD, alone on the list, marks the former key OTHER, then replaces
    // the list: the mark is cancelled by THIRD.
    apply_at(&h, THIRD, None, &ALL, req(Action::Remove, ADMIN), t0)
        .await
        .unwrap();
    due(&h, &ALL, t0 + DELAY).await;
    let t1 = t0 + DELAY + Duration::from_hours(1);
    apply_at(
        &h,
        THIRD,
        None,
        &ALL,
        req(Action::Remove, OTHER).compromised(None),
        t1,
    )
    .await
    .unwrap();
    let replaced = apply_at(
        &h,
        THIRD,
        None,
        &ALL,
        req(Action::Set, ADMIN).replacing(true),
        t1,
    )
    .await
    .unwrap();
    let [e] = replaced.events.as_slice() else {
        panic!("{:?}", replaced.events);
    };
    assert_eq!(e.kind, RemovalEventKind::Cancelled);
    assert_eq!(e.cancelled_by.as_ref().map(Vid::as_str), Some(THIRD));
    assert_eq!(e.removal.did.as_str(), OTHER);
    assert_eq!(told(e), [ADMIN, OTHER]);
}

/// Held under config: told to the configured key, the stored keys and the
/// target. Resumed, then applied: told to the list as written and the
/// target, though the target has left.
#[tokio::test]
async fn held_resumed_and_applied_are_each_one_event() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    removal_pending(&h, t0).await;
    let held = due_events(&h, Some(ADMIN), &ALL, t0 + DELAY).await;
    let [e] = held.as_slice() else {
        panic!("{held:?}");
    };
    assert_eq!(e.kind, RemovalEventKind::Held);
    assert_eq!(told(e), [ADMIN, OTHER, THIRD]);
    assert!(
        due_events(&h, Some(ADMIN), &ALL, t0 + DELAY * 2)
            .await
            .is_empty()
    );

    let t1 = t0 + DELAY * 3;
    let resumed = due_events(&h, None, &ALL, t1).await;
    let [e] = resumed.as_slice() else {
        panic!("{resumed:?}");
    };
    assert_eq!(e.kind, RemovalEventKind::Resumed);
    assert_eq!(told(e), [OTHER, THIRD]);
    assert_eq!(
        e.payload("urn:uuid:n")["removal"]["effectiveAt"],
        json!(at(t1 + DELAY))
    );

    let applied = due_events(&h, None, &ALL, t1 + DELAY).await;
    let [e] = applied.as_slice() else {
        panic!("{applied:?}");
    };
    assert_eq!(e.kind, RemovalEventKind::Applied);
    assert_eq!(told(e), [OTHER, THIRD], "the target is told though it left");
    assert!(e.lapse_reason.is_none());
}

/// A due removal whose requester is no longer a candidate lapses
/// (`requesterNotListed`); one whose target was dropped first lapses
/// (`targetLeft`), told to the keys in effect and the target.
#[tokio::test]
async fn a_lapse_names_its_reason() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    removal_pending(&h, t0).await;
    let lapsed = due_events(&h, None, &[ADMIN, THIRD], t0 + DELAY).await;
    let [e] = lapsed.as_slice() else {
        panic!("{lapsed:?}");
    };
    assert_eq!(e.kind, RemovalEventKind::Lapsed);
    assert_eq!(e.lapse_reason, Some(LapseReason::RequesterNotListed));
    assert_eq!(told(e), [THIRD], "OTHER is no longer a candidate");

    let h = Harness::new();
    removal_pending(&h, t0).await;
    let r = management_client::resolve(&h.stores, None, &vids(&[OTHER]))
        .await
        .unwrap();
    let dropped = management_client::drop_stale(&h.stores, &r).await;
    let [e] = dropped.as_slice() else {
        panic!("{dropped:?}");
    };
    assert_eq!(e.kind, RemovalEventKind::Lapsed);
    assert_eq!(e.lapse_reason, Some(LapseReason::TargetLeft));
    assert_eq!(told(e), [OTHER, THIRD]);
}

/// A delivery is owed while pending and before it gives up; only the key it
/// went to settles it; a settled or expired row is swept an hour later.
#[tokio::test]
async fn a_removal_notice_delivery_is_settled_only_by_its_recipient() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    let gives_up = t0 + Duration::from_hours(24);
    let d = RemovalNoticeDelivery::pending(
        "urn:uuid:n".into(),
        "urn:uuid:t".into(),
        Vid::new(OTHER),
        t0,
        gives_up,
        json!({ "noticeId": "urn:uuid:n" }),
    );
    h.stores.put_removal_notice(&d).await.unwrap();
    let unsent = |now| management_client::unsent_removal_notices(&h.stores, now, |_| false);
    assert!(
        unsent(t0).await.unwrap().is_empty(),
        "not while still queueing"
    );
    let again = unsent(t0 + Duration::from_mins(5)).await.unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].payload["noticeId"], "urn:uuid:n");
    assert!(
        management_client::unsent_removal_notices(&h.stores, t0 + Duration::from_mins(5), |t| {
            t == "urn:uuid:t"
        })
        .await
        .unwrap()
        .is_empty(),
        "not while a push carries it"
    );
    assert!(
        unsent(gives_up).await.unwrap().is_empty(),
        "not past its window"
    );
    let owed = |now| management_client::removal_notice_owed(&h.stores, "urn:uuid:t", now);
    assert!(owed(t0).await.unwrap());
    assert!(!owed(gives_up).await.unwrap());
    assert!(
        !management_client::removal_notice_owed(&h.stores, "urn:uuid:none", t0)
            .await
            .unwrap()
    );
    assert!(
        !management_client::removal_notice_answered(
            &h.stores,
            "urn:uuid:none",
            &Vid::new(OTHER),
            true
        )
        .await
        .unwrap()
    );
    // Another key's answer is consumed and ignored.
    assert!(
        management_client::removal_notice_answered(&h.stores, "urn:uuid:t", &Vid::new(THIRD), true)
            .await
            .unwrap()
    );
    assert!(owed(t0).await.unwrap());
    let pending = h
        .stores
        .removal_notice_for_update("urn:uuid:t")
        .await
        .unwrap()
        .unwrap();
    assert!(
        management_client::removal_notice_answered(&h.stores, "urn:uuid:t", &Vid::new(OTHER), true)
            .await
            .unwrap()
    );
    assert!(!owed(t0).await.unwrap());
    // Of two answers the first one recorded stands: a refusal after it, and
    // one written from what was read before it, change nothing.
    assert!(
        management_client::removal_notice_answered(
            &h.stores,
            "urn:uuid:t",
            &Vid::new(OTHER),
            false
        )
        .await
        .unwrap()
    );
    let mut refused = pending.record.clone();
    refused.state = RemovalNoticeState::Refused;
    assert!(
        !h.stores
            .replace_removal_notice(&pending, &refused)
            .await
            .unwrap()
    );
    let row = h
        .stores
        .removal_notice("urn:uuid:t")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.state, RemovalNoticeState::Acknowledged);
    assert!(
        unsent(t0 + Duration::from_mins(5))
            .await
            .unwrap()
            .is_empty(),
        "not once acknowledged"
    );

    let sweep = |now| management_client::sweep_removal_notices(&h.stores, now);
    assert_eq!(sweep(gives_up).await.unwrap(), 0, "kept an hour past");
    assert_eq!(sweep(gives_up + Duration::from_hours(1)).await.unwrap(), 1);
    assert!(
        h.stores
            .removal_notice("urn:uuid:t")
            .await
            .unwrap()
            .is_none()
    );
}

// ---- a listed key that rotates (VTI-CLT-025) -----------------------------------

const NEW: &str = "did:key:z6MkRotated";

/// `from`'s holder has moved its entry to `to`; `candidates` are the admins
/// after it.
async fn rotate(
    h: &Harness,
    configured: Option<&str>,
    candidates: &[&str],
    from: &str,
    to: &str,
    now: SystemTime,
) -> Result<Option<Vec<RemovalEvent>>, HcpError> {
    management_client::follow_rotation(
        &h.stores,
        &h.audit,
        configured,
        &vids(candidates),
        &Vid::new(from),
        &Vid::new(to),
        now,
    )
    .await
}

/// `[ADMIN (primary), OTHER, THIRD]`, listed at `t0`.
async fn three_keys(h: &Harness, t0: SystemTime) {
    apply_at(h, ADMIN, None, &ALL, req(Action::Set, ADMIN), t0)
        .await
        .unwrap();
    for did in [OTHER, THIRD] {
        apply_at(h, ADMIN, None, &ALL, req(Action::Add, did), t0)
            .await
            .unwrap();
    }
}

fn dids(record: &ManagementClientRecord) -> Vec<&str> {
    record.keys.iter().map(|k| k.did.as_str()).collect()
}

/// A rotated key keeps its place and its role: the primary stays the primary,
/// another key does not become it, and the person stays the person.
#[tokio::test]
async fn vti_clt_025_the_list_follows_a_listed_keys_rotation() {
    for (from, after, primary) in [
        (ADMIN, [NEW, OTHER, THIRD], NEW),
        (OTHER, [ADMIN, NEW, THIRD], ADMIN),
    ] {
        let h = Harness::new();
        let t0 = crate::clock::now();
        three_keys(&h, t0).await;
        let t1 = t0 + Duration::from_hours(1);
        let events = rotate(&h, None, &after, from, NEW, t1).await.unwrap();
        assert_eq!(events, Some(Vec::new()));
        let record = stored(&h).await;
        assert_eq!(dids(&record), after);
        assert_eq!(record.primary.as_ref().unwrap().as_str(), primary);
        assert_eq!(record.person.as_str(), ADMIN);
        assert_eq!(record.changed_by.as_str(), from);
        let r = management_client::resolve(&h.stores, None, &vids(&after))
            .await
            .unwrap();
        assert_eq!(r.source, Source::Store);
        assert!(r.dropped.is_empty());
    }
}

/// VTI-HCP-024: the old key's period closes, removed by itself, where the new
/// one's opens, added by the old; every other period is as it was.
#[tokio::test]
async fn vti_hcp_024_a_rotation_closes_one_period_and_opens_another() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    three_keys(&h, t0).await;
    let before = stored(&h).await.history;
    let t1 = t0 + Duration::from_hours(1);
    rotate(&h, None, &[NEW, OTHER, THIRD], ADMIN, NEW, t1)
        .await
        .unwrap()
        .unwrap();
    let after = stored(&h).await.history;
    assert_eq!(after.len(), 4);
    assert_eq!(after[1..3], before[1..3]);
    assert_eq!(after[0].from, before[0].from);
    let until = after[0].until.unwrap();
    assert_eq!(after[0].removed_by, Some(Vid::new(ADMIN)));
    assert_eq!(after[3].did.as_str(), NEW);
    assert_eq!(after[3].from, until, "no gap and no overlap");
    assert_eq!(after[3].added_by.as_str(), ADMIN);
    assert!(after[3].until.is_none());
}

/// VTI-HCP-023: while the configuration names the Management Client the list
/// does not change; once it no longer does, it follows.
#[tokio::test]
async fn vti_hcp_023_a_rotation_changes_nothing_under_config() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    three_keys(&h, t0).await;
    let before = stored(&h).await;
    let now = [NEW, OTHER, THIRD];
    for configured in [ADMIN, OTHER, NEW] {
        let done = rotate(&h, Some(configured), &now, ADMIN, NEW, t0).await;
        assert_eq!(done.unwrap(), None);
        assert_eq!(stored(&h).await, before);
    }
    assert!(
        rotate(&h, None, &now, ADMIN, NEW, t0)
            .await
            .unwrap()
            .is_some()
    );
}

/// VTI-HCP-021, VTI-HCP-022: a key that was not listed gains no place by
/// rotating, and neither does one that is no longer a candidate after it, nor
/// any where no list is stored.
#[tokio::test]
async fn vti_hcp_022_a_rotation_lists_no_one_new() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    assert_eq!(
        rotate(&h, None, &[NEW], ADMIN, NEW, t0).await.unwrap(),
        None
    );
    apply_at(&h, ADMIN, None, &ALL, req(Action::Set, ADMIN), t0)
        .await
        .unwrap();
    let before = stored(&h).await;
    let done = rotate(&h, None, &[ADMIN, NEW], OTHER, NEW, t0).await;
    assert_eq!(done.unwrap(), None, "not listed");
    let done = rotate(&h, None, &[OTHER], ADMIN, NEW, t0).await;
    assert_eq!(done.unwrap(), None, "not a candidate");
    assert_eq!(stored(&h).await, before);
}

/// VTI-HCP-026, VTI-AUD-003: one row, naming both keys, before the change; the
/// change is not made where the row cannot be.
#[tokio::test]
async fn vti_hcp_026_a_rotation_is_audited_first_or_not_followed() {
    let mut h = Harness::new();
    let t0 = crate::clock::now();
    three_keys(&h, t0).await;
    let before = stored(&h).await;
    let audit = std::mem::replace(&mut h.audit, Arc::new(DeadSink));
    let now = [NEW, OTHER, THIRD];
    let refused = rotate(&h, None, &now, ADMIN, NEW, t0).await;
    assert!(matches!(refused, Err(HcpError::AuditUnavailable)));
    assert_eq!(stored(&h).await, before);

    let rows = Arc::new(Rows::default());
    h.audit = rows.clone();
    rotate(&h, None, &now, ADMIN, NEW, t0).await.unwrap();
    // Followed once: the old key is no longer listed.
    assert_eq!(rotate(&h, None, &now, ADMIN, NEW, t0).await.unwrap(), None);
    let rows = rows.0.lock().unwrap().clone();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].action, management_client::SET_ACTION);
    assert_eq!(rows[0].outcome, "rotated");
    assert_eq!(rows[0].actor, ADMIN);
    assert_eq!(rows[0].resource.as_deref(), Some(NEW));
    h.audit = audit;
}

/// A key does not escape its removal by rotating: it applies to the new key at
/// the time it would have to the old, and can be cancelled as before.
#[tokio::test]
async fn vti_hcp_022_a_pending_removal_follows_the_rotated_key() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    three_keys(&h, t0).await;
    apply_at(&h, OTHER, None, &ALL, req(Action::Remove, ADMIN), t0)
        .await
        .unwrap();
    let asked = stored(&h).await.pending[0].clone();
    let now = [NEW, OTHER, THIRD];
    let t1 = t0 + Duration::from_hours(1);
    let events = rotate(&h, None, &now, ADMIN, NEW, t1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, RemovalEventKind::Requested);
    assert_eq!(events[0].recipients, vids(&[NEW, OTHER, THIRD]));
    let mut expected = asked;
    expected.did = Vid::new(NEW);
    assert_eq!(stored(&h).await.pending, [expected]);
    assert_eq!(
        due(&h, &now, t0 + DELAY - Duration::from_secs(1)).await,
        DueOutcome::default()
    );
    assert_eq!(due(&h, &now, t0 + DELAY).await.applied, 1);
    let record = stored(&h).await;
    assert_eq!(dids(&record), [OTHER, THIRD]);
    assert_eq!(record.primary.as_ref().unwrap().as_str(), OTHER);
}

/// The removals the old key asked for are the new one's, and do not lapse.
#[tokio::test]
async fn vti_hcp_022_a_rotated_keys_own_requests_stand() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    three_keys(&h, t0).await;
    apply_at(&h, ADMIN, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
    let now = [NEW, OTHER, THIRD];
    rotate(&h, None, &now, ADMIN, NEW, t0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(due(&h, &now, t0 + DELAY).await.applied, 1);
    let record = stored(&h).await;
    assert_eq!(dids(&record), [NEW, OTHER]);
    let gone = record.history.iter().find(|p| p.did.as_str() == THIRD);
    assert_eq!(gone.unwrap().removed_by, Some(Vid::new(NEW)));
}

/// VTI-HCP-024: a compromise mark is not escaped either. Once due, it is on
/// the old key's period and on the new one's, and the new key has left.
#[tokio::test]
async fn vti_hcp_024_a_compromise_mark_reaches_both_keys_of_a_rotation() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    three_keys(&h, t0).await;
    let since = t0 + Duration::from_mins(1);
    let marking = req(Action::Remove, ADMIN).compromised(Some(since));
    let t1 = t0 + Duration::from_hours(1);
    apply_at(&h, OTHER, None, &ALL, marking, t1).await.unwrap();
    let now = [NEW, OTHER, THIRD];
    let t2 = t1 + Duration::from_hours(1);
    let events = rotate(&h, None, &now, ADMIN, NEW, t2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(events.len(), 1);
    assert!(events[0].removal.compromised);
    assert_eq!(due(&h, &now, t1 + DELAY).await.applied, 2);
    let record = stored(&h).await;
    assert_eq!(dids(&record), [OTHER, THIRD]);
    let marked = |did: &str| {
        let p = record.history.iter().find(|p| p.did.as_str() == did);
        let p = p.unwrap();
        (p.from, p.compromised_since)
    };
    let old = marked(ADMIN);
    assert_eq!(old.1, Some(since.max(old.0)));
    let new = marked(NEW);
    assert_eq!(new.1, Some(new.0), "from when it joined");
}

/// The list does not follow a rotation onto a key marked compromised, with a
/// mark pending, or one whose mark there is no room to carry: the old key is
/// then dropped like any that is no longer a candidate.
#[tokio::test]
async fn vti_hcp_024_a_rotation_does_not_shed_or_revive_a_mark() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    three_keys(&h, t0).await;
    // THIRD leaves, and is marked compromised a day later.
    apply_at(&h, THIRD, None, &ALL, req(Action::Remove, THIRD), t0)
        .await
        .unwrap();
    let mark = req(Action::Remove, THIRD).compromised(None);
    apply_at(&h, OTHER, None, &ALL, mark, t0).await.unwrap();
    let pending = rotate(&h, None, &[OTHER, THIRD], ADMIN, THIRD, t0).await;
    assert_eq!(pending.unwrap(), None, "a mark pending");
    assert_eq!(due(&h, &ALL, t0 + DELAY).await.applied, 1);
    let marked = rotate(&h, None, &[OTHER, THIRD], ADMIN, THIRD, t0 + DELAY).await;
    assert_eq!(marked.unwrap(), None, "marked");
    let r = management_client::resolve(&h.stores, None, &vids(&[OTHER, THIRD]))
        .await
        .unwrap();
    let _ = management_client::drop_stale(&h.stores, &r).await;
    assert_eq!(dids(&stored(&h).await), [OTHER]);
}

/// As above, with every place for a pending removal taken.
#[tokio::test]
async fn vti_hcp_024_a_mark_with_no_room_to_carry_stops_the_rotation() {
    let h = Harness::new();
    let t0 = crate::clock::now();
    let former: Vec<String> = (1..MAX_PENDING_REMOVALS)
        .map(|i| format!("did:key:z6MkFormer{i}"))
        .collect();
    let mut all: Vec<&str> = vec![ADMIN, OTHER];
    all.extend(former.iter().map(String::as_str));
    apply_at(&h, ADMIN, None, &all, req(Action::Set, ADMIN), t0)
        .await
        .unwrap();
    apply_at(&h, ADMIN, None, &all, req(Action::Add, OTHER), t0)
        .await
        .unwrap();
    for did in &former {
        for (by, r) in [
            (ADMIN, req(Action::Add, did)),
            (did.as_str(), req(Action::Remove, did)),
            (OTHER, req(Action::Remove, did).compromised(None)),
        ] {
            apply_at(&h, by, None, &all, r, t0).await.unwrap();
        }
    }
    let mark = req(Action::Remove, ADMIN).compromised(None);
    apply_at(&h, OTHER, None, &all, mark, t0).await.unwrap();
    let before = stored(&h).await;
    assert_eq!(before.pending.len(), MAX_PENDING_REMOVALS);
    let done = rotate(&h, None, &[NEW, OTHER], ADMIN, NEW, t0).await;
    assert_eq!(done.unwrap(), None);
    assert_eq!(stored(&h).await, before);
}

/// Every audit row written.
#[derive(Default)]
struct Rows(std::sync::Mutex<Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry>>);

#[async_trait::async_trait]
impl vta_audit::AuditSink for Rows {
    async fn record(
        &self,
        entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
    ) -> Result<(), vti_common::error::AppError> {
        self.0.lock().unwrap().push(entry.clone());
        Ok(())
    }
}
