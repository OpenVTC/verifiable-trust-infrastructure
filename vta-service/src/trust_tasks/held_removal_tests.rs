//! A service that holds a key is told when the key is removed, or replaced under
//! its id, without waiting for it (VTI-KEY-233; `changed/0.3`, phase `removed`).

use super::*;
use crate::operations::did_webvh::revocation_notices::TOLD_OF_REMOVAL_ACTION;
use crate::operations::dids::held_change::{Removal, ReplacedKey};

const CHANGED_0_3: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_CHANGED_0_3;
/// A key that one of the DID's ids named before.
const FORMER: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const ADOPTED_0_3: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_3;

impl Service {
    /// Open the removal the version `1-zRemoved` published: it took `gone` out,
    /// and gave `replaced` another key.
    async fn open_removal(&self, gone: &str, replaced: &str) -> HeldChange {
        let did = self.held.did.clone();
        let raised = raise_bundle_version(&export_deps(self.state()), CONTEXT, &did)
            .await
            .unwrap();
        let stores = stores(&self.held.h);
        let holders = held_change::known_holders(stores, &did).await.unwrap();
        let new = NewChange {
            did,
            context_id: CONTEXT.into(),
            add: Vec::new(),
            remove: vec![RemovedKey {
                key_id: gone.into(),
                messaging: false,
            }],
            holders,
            started_by: self.admin.auth.did.clone(),
            revoked_at_version: None,
            removal: Some(Removal {
                version_id: "1-zRemoved".into(),
                replaced: vec![ReplacedKey {
                    key_id: replaced.into(),
                    former_public_key: FORMER.into(),
                    messaging: false,
                }],
                bundle_version: raised,
                hold_until: None,
            }),
            terms: None,
        };
        held_change::open(stores, new).await.unwrap()
    }

    /// Two more keys, loaded by the holder, one of them removed since and one
    /// replaced: the notice, both keys, and the bundle from before.
    async fn with_removal() -> (Self, Value, Vec<String>, Bundle) {
        let (s, added) = Self::with_more(2).await;
        let old = s.held.fetch().await;
        // What the bundle holds changes, as it does when a key is removed.
        s.add_operational().await;
        s.told().await;
        let change = s.open_removal(&added[0], &added[1]).await;
        // A second opening of the same version is the same change.
        let again = s.open_removal(&added[0], &added[1]).await;
        assert_eq!(change.change_id, again.change_id);
        let mut sent = s.told().await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        (s, sent.remove(0), added, old)
    }

    async fn answer_removed(&self, id: &str, digest: &str) -> Value {
        let payload = json!({
            "changeId": id,
            "did": self.held.did,
            "phase": "removed",
            "bundleDigest": digest,
        });
        let body = signed(&self.held.h, &self.held.sk, ADOPTED_0_3, payload).await;
        through_spine(&self.held.h, &self.held.auth, &body).await
    }

    async fn removals(&self) -> Vec<HeldChange> {
        held_change::changes(&self.state().webvh_ks, &self.held.did)
            .await
            .unwrap()
            .into_iter()
            .filter(HeldChange::is_removal)
            .collect()
    }

    /// `(outcome, detail)` of the rows of `action`.
    async fn rows_of(&self, action: &str) -> Vec<(String, String)> {
        let rows = self.held.rows.0.lock().await;
        rows.iter()
            .filter(|r| r.action == action)
            .map(|r| (r.outcome.clone(), r.detail.clone().unwrap_or_default()))
            .collect()
    }

    /// The stored row of the DID's changes.
    async fn stored(&self) -> (String, Value) {
        let key = format!("{}{}", held_change::CHANGES_PREFIX, self.held.did);
        let row = self.state().webvh_ks.get(key.clone()).await;
        (key, row.unwrap().unwrap())
    }

    /// Take the one removal to have been opened `secs` ago.
    async fn opened_ago(&self, secs: i64) {
        let (key, mut row) = self.stored().await;
        row["removals"][0]["startedAt"] = json!(crate::clock::now_secs() - secs);
        self.state().webvh_ks.insert(key, &row).await.unwrap();
    }
}

/// The holder is told which keys are gone, and which ids name another key. A
/// bundle fetched since closes the change, an older one does not.
#[tokio::test]
#[allow(deprecated)] // `removed` notices go in 0.3, also once 0.4 is served.
async fn vti_key_233_the_holder_of_a_removed_key_is_told_and_answers() {
    let (s, notice, added, old) = Service::with_removal().await;
    assert_eq!(notice["type"], json!(CHANGED_0_3));
    let p = &notice["payload"];
    serde_json::from_value::<vti_specs::vta::contexts::secrets::changed::v0_3::Payload>(p.clone())
        .unwrap();
    assert_eq!(p["phase"], "removed");
    assert_eq!(p["remove"], json!([added[0]]));
    assert_eq!(
        p["replaced"],
        json!([{ "keyId": added[1], "formerPublicKeyMultibase": FORMER }])
    );
    for absent in ["add", "revoke", "retire", "challenges"] {
        assert!(p[absent].is_null(), "{absent}: {p}");
    }
    assert!(p["bundleVersion"].as_u64().unwrap() > old.version, "{p}");
    let id = p["changeId"].as_str().unwrap();
    let shown = s.ask(&s.admin, LIST_0_3, json!({ "changeId": id })).await;
    let c = &shown["payload"]["changes"][0];
    assert_eq!(c["kind"], "removal", "{shown}");
    assert_eq!(c["waitingFor"], "removed", "{shown}");
    assert_eq!(c["predecessors"], json!([added[0]]), "{shown}");
    assert_eq!(c["replaced"], p["replaced"], "{shown}");
    assert_eq!(c["removedInVersionId"], "1-zRemoved", "{shown}");
    // 0.1 has no word for it.
    let b = s.ask(&s.admin, LIST, json!({ "changeId": id })).await;
    assert_eq!(b["payload"]["changes"], json!([]), "{b}");

    let b = s.answer_removed(id, &old.digest).await;
    assert_eq!(
        code(&b),
        "vta/contexts/secrets/adopted:bundleMismatch",
        "{b}"
    );
    let new = s.held.fetch().await;
    let b = s.answer_removed(id, &new.digest).await;
    assert_eq!(code(&b), "", "{b}");
    assert_eq!(b["payload"]["phase"], "removed", "{b}");
    assert_eq!(s.removals().await[0].state, State::Completed);
    assert!(s.told().await.is_empty());
}

/// A holder that says nothing is on record once, holds up no later change to its
/// keys, and is asked for 90 days.
#[tokio::test]
async fn a_silent_holder_is_on_record_once_and_holds_up_nothing() {
    let (s, notice, added, _) = Service::with_removal().await;
    let id = notice["payload"]["changeId"].as_str().unwrap();
    let failures = async || {
        let rows = s.rows_of(TOLD_OF_REMOVAL_ACTION).await;
        rows.into_iter().filter(|r| r.0 == "failure").count()
    };
    crate::messaging::push::tidy_held_changes(s.state()).await;
    assert_eq!(failures().await, 0, "it still has time");
    s.opened_ago(2 * 3600).await;
    for _ in 0..2 {
        crate::messaging::push::tidy_held_changes(s.state()).await;
        assert_eq!(failures().await, 1);
    }
    s.rotate("operational").await;
    assert!(s.removals().await[0].state.is_open());

    s.opened_ago(held_change::UNANSWERED_AFTER_SECS + 1).await;
    for _ in 0..2 {
        crate::messaging::push::tidy_held_changes(s.state()).await;
    }
    assert!(s.removals().await[0].is_unanswered());
    let rows = s.rows_of(held_change::UNANSWERED_ACTION).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0]
            .1
            .contains(&format!("removed={},{}", added[0], added[1]))
    );
    let shown = s.ask(&s.admin, LIST_0_3, json!({ "changeId": id })).await;
    let c = &shown["payload"]["changes"][0];
    assert_eq!(c["state"], "unanswered", "{shown}");
    assert_eq!(c["kind"], "removal", "{shown}");
}

/// An administrator can say at 0.3 that the service stopped using the key. The
/// service can still say so itself.
#[tokio::test]
async fn an_administrator_confirms_a_removal() {
    let (s, notice, _, old_bundle) = Service::with_removal().await;
    let id = notice["payload"]["changeId"].as_str().unwrap();
    let word = json!({
        "did": s.held.did, "changeId": id, "holder": s.held.auth.did,
        "gate": "removed", "reason": "asked its operator",
    });
    let mut old = word.clone();
    old["gate"] = json!("retired");
    let b = s.ask(&s.admin, ADVANCE, old).await;
    assert_eq!(code(&b), "vta/dids/changes:unknownChange", "{b}");
    let hold = s.ask(&s.admin, ADVANCE_0_3, word.clone()).await;
    s.held.h.approve(&s.admin, &hold).await;
    let b = s.ask(&s.admin, ADVANCE_0_3, word).await;
    assert_eq!(code(&b), "", "{b}");
    assert_eq!(s.removals().await[0].state, State::Completed);

    // The service's own answer is still checked, and kept beside that word.
    let b = s.answer_removed(id, &old_bundle.digest).await;
    assert_eq!(
        code(&b),
        "vta/contexts/secrets/adopted:bundleMismatch",
        "{b}"
    );
    let b = s.answer_removed(id, &s.held.fetch().await.digest).await;
    assert_eq!(code(&b), "", "{b}");
    let c = s.removals().await.remove(0);
    assert_eq!(c.state, State::Completed);
    assert_eq!(c.holders[0].confirmations.len(), 2);
}

/// An earlier version reads the changes it knows, and no removal among them.
#[tokio::test]
async fn a_removal_is_stored_apart_from_the_other_changes() {
    let (s, _, added, _) = Service::with_removal().await;
    s.revoke_and_stop(&added[1]).await;
    s.told().await;
    let (_, row) = s.stored().await;
    let phases = |list: &str| -> Vec<Value> {
        let list = row[list].as_array().unwrap();
        list.iter().map(|c| c["phase"].clone()).collect()
    };
    assert_eq!(phases("changes"), [json!("revoke")]);
    assert_eq!(phases("removals"), [json!("removed")]);
    assert_eq!(s.removals().await.len(), 1);
    assert_eq!(s.revocations().await.len(), 1);
}
