//! A service that holds a key is told when the key is revoked for compromise
//! (VTI-KEY-229), from `vta/dids/keys/revoke` to the service's answer: through
//! the handler, and stopped at each step in between.

use super::*;
use crate::operations::context_secrets_release::raise_bundle_version;
use crate::operations::did_webvh::key_roles_revoke::{KeyRoleRevoke, revoke_key_role_key};
use crate::operations::did_webvh::revocation_notices::{TOLD_ACTION, open_owed};
use crate::operations::dids::role_keys::{OwedRevocation, REVOKED_PREFIX, owed_revocations};
use crate::trust_tasks::contexts::export_deps;

const ADD: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.4";
const REVOKE: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5;

impl Service {
    /// The identity with `n` more signing keys, loaded by its holder.
    async fn with_more(n: usize) -> (Self, Vec<String>) {
        let s = Self::new().await;
        let mut added = Vec::new();
        for _ in 0..n {
            let b = s.add_operational().await;
            added.push(b["keys"][0]["verificationMethod"].as_str().unwrap().into());
        }
        (s, added)
    }

    async fn add_operational(&self) -> Value {
        let call = |payload: Value| async {
            body(
                &crate::trust_tasks::dids_keys_add::handle_keys_add(
                    self.state(),
                    &self.admin.auth,
                    doc_with(&self.admin.auth.did, ADD, payload),
                )
                .await,
            )
        };
        let mut add = json!({
            "did": self.held.did, "role": "operational", "keyType": "ed25519",
        });
        let b = call(add.clone()).await;
        add["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        let hold = call(add.clone()).await;
        self.held.h.approve(&self.admin, &hold).await;
        let b = call(add).await;
        assert_eq!(b["payload"]["outcome"], "applied", "{b}");
        b["payload"].clone()
    }

    async fn ask_revoke(&self, payload: &Value) -> Value {
        body(
            &crate::trust_tasks::dids_keys_revoke::handle_keys_revoke(
                self.state(),
                &self.admin.auth,
                doc_with(&self.admin.auth.did, REVOKE, payload.clone()),
            )
            .await,
        )
    }

    /// The approved request that revokes `key`, not yet applied.
    async fn approved_revocation(&self, key: &str) -> Value {
        let mut apply = json!({
            "did": self.held.did,
            "role": "operational",
            "verificationMethod": key,
            "compromisedSince": "2026-01-01T00:00:00Z",
        });
        let b = self.ask_revoke(&apply).await;
        let id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        assert!(id.is_string(), "{b}");
        apply["previewId"] = id;
        let hold = self.ask_revoke(&apply).await;
        self.held.h.approve(&self.admin, &hold).await;
        apply
    }

    /// Revoke `key`, and stop before anything is done about its holders.
    async fn revoke_and_stop(&self, key: &str) {
        let apply = self.approved_revocation(key).await;
        assert!(self.owed().await.iter().all(|o| o.revoked[0].key_id != key));
        let config = self.state().config.read().await.clone();
        let resolver = self.state().did_resolver.as_ref().unwrap();
        let out = revoke_key_role_key(
            &AppendDeps::from_app_state(self.state(), &config, resolver),
            crate::operations::dids::DidStores::from_state(self.state()),
            &self.admin.auth,
            REVOKE,
            Some(std::time::SystemTime::now()),
            &apply,
        )
        .await
        .unwrap();
        assert!(matches!(out, KeyRoleRevoke::Applied(_)), "{out:?}");
    }

    async fn owed(&self) -> Vec<OwedRevocation> {
        let rows = owed_revocations(&self.state().keys_ks).await.unwrap();
        rows.into_iter().map(|(o, _)| o).collect()
    }

    async fn owed_rows(&self) -> Rows {
        let rows = self.state().keys_ks.prefix_iter_raw(REVOKED_PREFIX).await;
        rows.unwrap()
            .into_iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect()
    }

    /// What a pass sends.
    async fn told(&self) -> Vec<Value> {
        crate::messaging::push::take_pushes(self.state());
        held_changes::tell_revoked(self.state()).await;
        held_changes::send_due(self.state()).await;
        crate::messaging::push::take_pushes(self.state())
            .into_iter()
            .map(|p| p.body)
            .collect()
    }

    async fn revocations(&self) -> Vec<HeldChange> {
        held_change::changes(&self.state().webvh_ks, &self.held.did)
            .await
            .unwrap()
            .into_iter()
            .filter(HeldChange::is_revocation)
            .collect()
    }

    /// `(outcome, detail)` of what is on record about telling the holders.
    async fn told_rows(&self) -> Vec<(String, String)> {
        let rows = self.held.rows.0.lock().await;
        rows.iter()
            .filter(|r| r.action == TOLD_ACTION)
            .map(|r| (r.outcome.clone(), r.detail.clone().unwrap_or_default()))
            .collect()
    }

    async fn answer_revoked(&self, id: &str, digest: &str) -> Value {
        self.held
            .send(json!({
                "changeId": id,
                "did": self.held.did,
                "phase": "revoked",
                "bundleDigest": digest,
            }))
            .await
    }
}

/// The request that revokes a key tells its holder, with a signed notice that
/// names the key and no more. Only a bundle fetched since, without the key,
/// closes it.
#[tokio::test]
async fn vti_key_229_the_holder_of_a_revoked_key_is_told_and_answers() {
    let (s, added) = Service::with_more(1).await;
    let key = &added[0];
    let old = s.held.fetch().await;
    assert!(old.keys.contains_key(key));
    let apply = s.approved_revocation(key).await;
    assert!(s.owed().await.is_empty(), "nothing is revoked yet");
    crate::messaging::push::take_pushes(s.state());
    let b = s.ask_revoke(&apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");

    let mut sent = crate::messaging::push::take_pushes(s.state());
    assert_eq!(sent.len(), 1, "told by the request itself");
    let sent = sent.remove(0);
    assert_eq!(sent.recipient_did, s.held.auth.did);
    assert_eq!(sent.body["type"], json!(CHANGED));
    let p = sent.body["payload"].as_object().unwrap();
    assert_eq!(p["phase"], "revoke");
    assert_eq!(p["revoke"], json!([key]));
    let members: Vec<&str> = p.keys().map(String::as_str).collect();
    let mut expected = [
        "adoptBefore",
        "changeId",
        "contextId",
        "did",
        "phase",
        "revoke",
    ];
    expected.sort_unstable();
    let mut members = members;
    members.sort_unstable();
    assert_eq!(members, expected);
    assert!(s.owed().await.is_empty());
    let rows = s.told_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "success");
    let id = p["changeId"].as_str().unwrap();
    assert_eq!(
        rows[0].1,
        format!(
            "change={id}; previewId={}; revoked={key}; told={}",
            apply["previewId"].as_str().unwrap(),
            s.held.entry().await
        ),
        "key ids, and nothing else of the key"
    );

    let c = s.change(id).await;
    assert_eq!(c["kind"], "revocation", "{c}");
    assert_eq!(c["waitingFor"], "revoked", "{c}");
    let b = s.answer_revoked(id, &old.digest).await;
    assert_eq!(
        code(&b),
        "vta/contexts/secrets/adopted:bundleMismatch",
        "{b}"
    );
    let new = s.held.fetch().await;
    assert!(new.version > old.version);
    assert!(!new.keys.contains_key(key));
    let b = s.answer_revoked(id, &new.digest).await;
    assert_eq!(code(&b), "", "{b}");
    assert_eq!(s.change(id).await["state"], "completed");
    assert!(s.told().await.is_empty());
    assert_eq!(s.revocations().await.len(), 1);
}

/// Stopped after each step, the next pass goes on from there: the holder is
/// told, of one change, with the version raised once.
#[tokio::test]
async fn a_revocation_stopped_at_any_step_still_reaches_its_holder() {
    for stop in 0..4 {
        let (s, added) = Service::with_more(1).await;
        let old = s.held.fetch().await;
        s.revoke_and_stop(&added[0]).await;
        let rows = s.owed_rows().await;
        assert_eq!(rows.len(), 1, "owed with the revocation");
        assert!(s.revocations().await.is_empty());

        let config = s.state().config.read().await.clone();
        let resolver = s.state().did_resolver.as_ref().unwrap();
        let deps = AppendDeps::from_app_state(s.state(), &config, resolver);
        let export = export_deps(s.state());
        match stop {
            0 => {}
            // The version is raised, nothing is opened.
            1 => {
                let v = raise_bundle_version(&export, CONTEXT, &s.held.did).await;
                assert_eq!(v.unwrap(), old.version + 1);
            }
            // It is opened and audited, the owed row stays.
            2 => {
                assert_eq!(open_owed(&deps, &export).await.unwrap(), 1);
                for (k, v) in &rows {
                    s.state()
                        .keys_ks
                        .insert_raw(k.clone(), v.clone())
                        .await
                        .unwrap();
                }
            }
            // It is opened, no notice is queued.
            _ => {
                assert_eq!(open_owed(&deps, &export).await.unwrap(), 1);
                assert!(s.owed().await.is_empty());
            }
        }
        let sent = s.told().await;
        assert_eq!(sent.len(), 1, "stopped after step {stop}");
        assert_eq!(sent[0]["payload"]["revoke"], json!([added[0]]));
        assert!(s.owed().await.is_empty(), "{stop}");
        let kept = s.revocations().await;
        assert_eq!(kept.len(), 1, "{stop}");
        assert_eq!(kept[0].bundle_floor, Some(old.version + 1), "{stop}");
        assert_eq!(s.held.fetch().await.version, old.version + 1, "{stop}");
    }
}

/// A bundle built before the revocation is never released as one built after.
#[tokio::test]
async fn a_raised_version_is_given_to_no_earlier_bundle() {
    use crate::operations::context_secrets_release::{
        commit_bundle_version, propose_bundle_version,
    };
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    let contexts = &s.state().contexts_ks;
    let did = &s.held.did;
    let being_built = propose_bundle_version(contexts, did, "the state before")
        .await
        .unwrap();
    s.revoke_and_stop(&added[0]).await;
    let raised = raise_bundle_version(&export_deps(s.state()), CONTEXT, did)
        .await
        .unwrap();
    assert!(
        !commit_bundle_version(contexts, did, &being_built)
            .await
            .unwrap()
    );
    let again = raise_bundle_version(&export_deps(s.state()), CONTEXT, did).await;
    assert_eq!(again.unwrap(), raised, "raised once for one state");
}

/// Two revocations before the holder is told of either, and one during a
/// rotation of the same key: it is told of every key, and asked to load or keep
/// none that was revoked.
#[tokio::test]
async fn revocations_in_quick_succession_and_during_a_rotation_all_reach_the_holder() {
    let (s, added) = Service::with_more(3).await;
    s.held.fetch().await;
    let mut request = json!({
        "did": s.held.did, "role": "operational", "replace": [added[2]],
    });
    let b = s.ask(&s.admin, ROTATE_1_6, request.clone()).await;
    request["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let hold = s.ask(&s.admin, ROTATE_1_6, request.clone()).await;
    s.held.h.approve(&s.admin, &hold).await;
    let b = s.ask(&s.admin, ROTATE_1_6, request).await;
    assert_eq!(b["payload"]["outcome"], "waitingForHolder", "{b}");
    let rotation = b["payload"]["change"]["changeId"].as_str().unwrap();
    let delivered = s.notice(rotation).await;

    for key in &added {
        s.revoke_and_stop(key).await;
    }
    assert_eq!(s.owed().await.len(), 3);
    let config = s.state().config.read().await.clone();
    let resolver = s.state().did_resolver.as_ref().unwrap();
    let deps = AppendDeps::from_app_state(s.state(), &config, resolver);
    assert_eq!(open_owed(&deps, &export_deps(s.state())).await.unwrap(), 3);
    let sent = s.told().await;
    let mut told: Vec<String> = Vec::new();
    for n in sent.iter().filter(|n| n["payload"]["phase"] == "revoke") {
        assert!(n["payload"].get("add").is_none(), "{n}");
        told.push(n["payload"]["revoke"][0].as_str().unwrap().into());
    }
    told.sort();
    let mut all = added.clone();
    all.sort();
    assert_eq!(told, all);
    // The rotation of a revoked key publishes nothing, though its holder has
    // the new one.
    let before = s.document().await;
    let bundle = s.held.fetch().await;
    let proofs = s.held.proofs(&delivered, &bundle);
    let b = s
        .held
        .send(s.held.loaded(rotation, &bundle.digest, proofs))
        .await;
    assert_eq!(code(&b), "", "{b}");
    step!(s, Step::Superseded(_));
    assert_eq!(s.document().await, before);

    // One fetch answers for all three.
    let bundle = s.held.fetch().await;
    for c in s.revocations().await {
        let b = s.answer_revoked(&c.change_id, &bundle.digest).await;
        assert_eq!(code(&b), "", "{b}");
    }
    assert!(s.revocations().await.iter().all(|c| !c.state.is_open()));
}

/// Who is told is who holds the key when the notice is sent: not an entry that
/// was removed or cut down since the revocation, before the change is opened
/// or after.
#[tokio::test]
async fn a_holder_that_lost_the_key_since_is_told_nothing() {
    for opened in [false, true] {
        for gone in [false, true] {
            let (s, added) = Service::with_more(1).await;
            s.held.fetch().await;
            s.revoke_and_stop(&added[0]).await;
            if opened {
                let config = s.state().config.read().await.clone();
                let resolver = s.state().did_resolver.as_ref().unwrap();
                let deps = AppendDeps::from_app_state(s.state(), &config, resolver);
                open_owed(&deps, &export_deps(s.state())).await.unwrap();
            }
            if gone {
                vti_common::acl::delete_acl_entry(&s.state().acl_ks, &s.held.auth.did)
                    .await
                    .unwrap();
            } else {
                s.held
                    .capabilities(vec![Capability::ContextMessagingRelease])
                    .await;
            }
            let sent = s.told().await;
            assert!(sent.is_empty(), "opened {opened}, gone {gone}: {sent:?}");
            assert!(s.owed().await.is_empty());
            assert!(s.revocations().await.iter().all(|c| !c.state.is_open()));
        }
    }
}

/// An identity no service holds owes nobody anything, and one another party
/// changes is that party's to tell of.
#[tokio::test]
async fn nobody_is_told_where_there_is_no_holder_to_tell() {
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    s.revoke_and_stop(&added[0]).await;
    let row = format!("{}{}", holder_record::HOLDER_PREFIX, s.held.did);
    let owner = holder_record::Row {
        owner: holder_record::Owner::Vta("did:web:other.example".into()),
        ..Default::default()
    };
    s.state().webvh_ks.insert(row, &owner).await.unwrap();
    assert!(s.told().await.is_empty());
    assert!(s.owed().await.is_empty() && s.revocations().await.is_empty());
    let rows = s.told_rows().await;
    assert!(matches!(&rows[..], [(o, d)] if o == "failure" && d.contains("told=nobody")));
}

/// A notice that cannot be opened is tried again on every pass, holds up no
/// other, and is given up, on record, after as long as an unanswered one.
#[tokio::test]
async fn an_owed_notice_is_retried_and_does_not_stay_for_ever() {
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    s.revoke_and_stop(&added[0]).await;
    // A key record that cannot be read: the bundle's state is not known.
    let keys = &s.state().keys_ks;
    let bad = crate::keys::store_key("unreadable");
    keys.insert_raw(bad.clone(), b"{".to_vec()).await.unwrap();
    assert!(s.told().await.is_empty());
    assert_eq!(s.owed().await.len(), 1, "kept");
    assert!(s.told_rows().await.is_empty());

    let rows = s.owed_rows().await;
    let mut late: Value = serde_json::from_slice(&rows[0].1).unwrap();
    late["at"] = json!(crate::clock::now_secs() - held_change::REVOCATION_WAITS_SECS - 1);
    keys.insert_raw(rows[0].0.clone(), serde_json::to_vec(&late).unwrap())
        .await
        .unwrap();
    assert!(s.told().await.is_empty());
    assert!(s.owed().await.is_empty());
    let on_record = s.told_rows().await;
    assert!(matches!(&on_record[..], [(o, d)] if o == "failure" && d.contains("given up")));

    // With the record readable, the notice as it was owed goes out.
    keys.remove(bad).await.unwrap();
    keys.insert_raw(rows[0].0.clone(), rows[0].1.clone())
        .await
        .unwrap();
    assert_eq!(s.told().await.len(), 1);
}

/// A revocation nobody answered is ended, and that is on record.
#[tokio::test]
async fn an_unanswered_revocation_is_audited_when_it_ends() {
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    s.revoke_and_stop(&added[0]).await;
    s.told().await;
    let webvh = &s.state().webvh_ks;
    let key = format!("{}{}", held_change::CHANGES_PREFIX, s.held.did);
    let mut row: Value = webvh.get(key.clone()).await.unwrap().unwrap();
    let old = crate::clock::now_secs() - held_change::REVOCATION_WAITS_SECS - 1;
    row["changes"][0]["startedAt"] = json!(old);
    webvh.insert(key, &row).await.unwrap();
    let ended = held_change::prune(webvh, &s.state().acl_ks).await.unwrap();
    assert_eq!(ended.len(), 1);
    held_changes::record_unanswered(s.state(), &ended).await;
    let again = held_change::prune(webvh, &s.state().acl_ks).await.unwrap();
    assert!(again.is_empty());
    let rows = s.held.rows.0.lock().await;
    let mut unanswered = rows
        .iter()
        .filter(|r| r.action == held_change::UNANSWERED_ACTION);
    let detail = unanswered.next().unwrap().detail.clone().unwrap();
    assert!(detail.contains(&added[0]), "{detail}");
    assert!(unanswered.next().is_none());
}
