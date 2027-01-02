//! A service that holds a key is told when the key is revoked for compromise
//! (VTI-VTA-063), from `vta/dids/keys/revoke` to the service's answer: through
//! the handler, and stopped at each step in between.

use super::*;
use crate::operations::context_secrets_release::raise_bundle_version;
use crate::operations::did_webvh::key_roles_revoke::{KeyRoleRevoke, revoke_key_role_key};
use crate::operations::did_webvh::revocation_notices::{TOLD_ACTION, open_owed};
use crate::operations::dids::role_keys::{OwedRevocation, REVOKED_PREFIX, owed_revocations};
use crate::trust_tasks::contexts::export_deps;

const ADD: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.4";
const UPGRADE: &str = "https://trusttasks.org/spec/vta/dids/upgrade/1.2";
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
        self.add_key("operational", "ed25519").await
    }

    pub(super) async fn add_key(&self, role: &str, key_type: &str) -> Value {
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
            "did": self.held.did, "role": role, "keyType": key_type,
            "ext": { "org.openvtc.holder-break": { "acknowledge": true } },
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
        rows.rows.into_iter().map(|(o, _)| o).collect()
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

    /// An export of `resource` on the audit trail, as the VTA keeps it.
    async fn exported(&self, actor: &str, channel: &str, resource: &str, detail: Option<String>) {
        vta_audit::record_with_detail(
            &vta_audit::shared_keyspace_sink(self.state().audit_ks.clone()),
            "key.secret_export",
            actor,
            Some(resource),
            "success",
            Some(channel),
            None,
            detail.as_deref(),
        )
        .await
        .unwrap();
    }

    /// Change the one owed row.
    async fn change_owed(&self, change: impl FnOnce(&mut Value)) {
        let (key, raw) = self.owed_rows().await.remove(0);
        let mut row: Value = serde_json::from_slice(&raw).unwrap();
        change(&mut row);
        let raw = serde_json::to_vec(&row).unwrap();
        self.state().keys_ks.insert_raw(key, raw).await.unwrap();
    }

    /// Change the holder's access entry, its credential included.
    async fn change_entry(&self, change: impl FnOnce(&mut vti_common::acl::AclEntry)) {
        let acl = &self.state().acl_ks;
        let mut entry = vti_common::acl::get_acl_entry(acl, &self.held.auth.did)
            .await
            .unwrap()
            .unwrap();
        // Straight into the row: a write through the ACL can end its holding.
        acl.remove(format!("acl:{}", entry.did)).await.unwrap();
        change(&mut entry);
        acl.insert(format!("acl:{}", entry.did), &entry)
            .await
            .unwrap();
    }

    /// An identity with a single key that this VTA minted and nobody holds.
    async fn level_one(&self) -> String {
        use crate::operations::did_webvh::{
            CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
        };
        let config = self.state().config.read().await;
        let resolver = self.state().did_resolver.as_ref().unwrap();
        create_did_webvh(
            &CreateDidWebvhDeps::from_app_state(self.state(), &config, resolver),
            &self.admin.auth,
            CreateDidWebvhParams {
                context_id: CONTEXT.into(),
                server_id: None,
                url: Some("https://legacy.example/".into()),
                path_mode: Default::default(),
                domain: None,
                label: Some("legacy".into()),
                portable: false,
                add_mediator_service: false,
                add_tsp_service: Some(false),
                additional_services: None,
                pre_rotation_count: 1,
                did_document: None,
                did_log: None,
                set_primary: false,
                pre_derived: None,
                signing_key_id: None,
                ka_key_id: None,
                template: None,
                template_context: None,
                template_vars: std::collections::HashMap::new(),
                is_vta_identity: false,
                did_method: None,
                scid_also_known_as: Some(false),
            },
            "test",
        )
        .await
        .unwrap()
        .did
    }

    /// Preview, approve and apply the raise of `did`.
    async fn raise(&self, did: &str) -> Value {
        let call = |payload: Value| async {
            body(
                &crate::trust_tasks::dids_upgrade::handle_upgrade(
                    self.state(),
                    &self.admin.auth,
                    doc_with(&self.admin.auth.did, UPGRADE, payload),
                )
                .await,
            )
        };
        let mut raise = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });
        let b = call(raise.clone()).await;
        raise["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        let hold = call(raise.clone()).await;
        self.held.h.approve(&self.admin, &hold).await;
        call(raise).await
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
async fn vti_vta_063_the_holder_of_a_revoked_key_is_told_and_answers() {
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
            "previewId={}; revoked={key}; change={id}; toTell={}",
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
    assert!(matches!(&rows[..], [(o, d)] if o == "failure" && d.contains("toTell=nobody")));
    let audited = s.held.rows.0.lock().await;
    let row = audited.iter().find(|r| r.action == TOLD_ACTION).unwrap();
    assert_eq!(row.context_id.as_deref(), Some(CONTEXT));
}

/// A notice that cannot be opened is tried again on every pass, is on record
/// once after an hour, and is given up, on record, after as long as an
/// unanswered one, but not for one fault then.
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
    s.change_owed(|o| o["at"] = json!(o["at"].as_i64().unwrap() - 3600))
        .await;
    for _ in 0..2 {
        assert!(s.told().await.is_empty());
    }
    let on_record = s.told_rows().await;
    assert!(
        matches!(&on_record[..], [(o, d)] if o == "failure" && d.contains("key:unreadable")),
        "once, naming the record: {on_record:?}"
    );

    let late = crate::clock::now_secs() - held_change::REVOCATION_WAITS_SECS - 1;
    s.change_owed(|o| o["at"] = json!(late)).await;
    assert!(s.told().await.is_empty());
    assert_eq!(s.owed().await.len(), 1, "one fault does not end it");
    s.change_owed(|o| o["lateFailures"] = json!(59)).await;
    assert!(s.told().await.is_empty());
    assert!(s.owed().await.is_empty());
    let on_record = s.told_rows().await;
    assert_eq!(on_record.len(), 2);
    assert!(on_record[1].1.contains("given up"), "{on_record:?}");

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
    for _ in 0..2 {
        crate::messaging::push::tidy_held_changes(s.state()).await;
    }
    let ended = s.revocations().await.remove(0);
    assert!(ended.is_unanswered());

    // 0.3 says how it ended, and that nobody is waited for; 0.1 cannot, so it
    // never shows it, as `aborted` least of all.
    let id = ended.change_id.as_str();
    let shown = s.ask(&s.admin, LIST_0_3, json!({ "changeId": id })).await;
    let change = &shown["payload"]["changes"][0];
    assert_eq!(change["state"], "unanswered", "{shown}");
    assert_eq!(change["kind"], "revocation", "{shown}");
    assert!(change["waitingFor"].is_null(), "{shown}");
    let open = s.ask(&s.admin, LIST_0_3, json!({})).await;
    assert_eq!(open["payload"]["changes"], json!([]), "{open}");
    for asked in [json!({ "changeId": id }), json!({ "includeEnded": true })] {
        let b = s.ask(&s.admin, LIST, asked).await;
        assert_eq!(b["payload"]["changes"], json!([]), "{b}");
    }
    let word = |gate: &str| {
        json!({
            "did": s.held.did, "changeId": id, "holder": s.held.auth.did,
            "gate": gate, "reason": "asked its operator",
        })
    };
    let b = s.ask(&s.admin, ADVANCE, word("retired")).await;
    assert_eq!(code(&b), "vta/dids/changes:unknownChange", "{b}");
    assert!(b["payload"]["message"].as_str().unwrap().contains("0.3"));
    for gate in ["retired", "removed"] {
        let b = s.ask(&s.admin, ADVANCE_0_3, word(gate)).await;
        assert_eq!(code(&b), "vta/dids/changes/advance:notWaiting", "{b}");
    }
    let b = s
        .ask(
            &s.admin,
            ABORT,
            json!({ "did": s.held.did, "changeId": id }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids/changes/abort:alreadyPublished", "{b}");
    assert!(b["payload"]["details"]["state"].is_null(), "{b}");

    let rows = s.held.rows.0.lock().await;
    let mut unanswered = rows
        .iter()
        .filter(|r| r.action == held_change::UNANSWERED_ACTION);
    let detail = unanswered.next().unwrap().detail.clone().unwrap();
    assert!(detail.contains(&added[0]), "{detail}");
    assert!(unanswered.next().is_none());
}

/// What the reconciler runs every minute tells the holders, with no request to
/// do it.
#[tokio::test]
async fn a_pass_of_the_reconciler_tells_the_holders() {
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    s.revoke_and_stop(&added[0]).await;
    crate::messaging::push::take_pushes(s.state());
    let resolver = s.state().did_resolver.as_ref().unwrap();
    crate::operations::did_webvh::key_role_reconcile::pass(s.state(), resolver).await;
    let sent = crate::messaging::push::take_pushes(s.state());
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].body["payload"]["revoke"], json!([added[0]]));
}

/// A raise that is applied sends what is owed: what is behind the refusal to
/// raise an identity a service holds with its keys revoked.
#[tokio::test]
async fn a_raise_tells_the_holders_that_are_owed_a_notice() {
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    s.revoke_and_stop(&added[0]).await;
    let other = s.level_one().await;
    crate::messaging::push::take_pushes(s.state());
    let b = s.raise(&other).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let sent = crate::messaging::push::take_pushes(s.state());
    let told = |p: &&crate::messaging::push::Pushed| p.body["type"] == CHANGED;
    assert_eq!(sent.iter().filter(told).count(), 1);
}

/// Who is to be told is one row; a holder that never can be is another, a
/// failure, with the reason.
#[tokio::test]
async fn a_holder_that_cannot_be_told_is_not_on_record_as_told() {
    for expired in [false, true] {
        let (s, added) = Service::with_more(1).await;
        s.held.fetch().await;
        let other = s.held.second_holder().await;
        let mine = s.held.entry().await;
        s.revoke_and_stop(&added[0]).await;
        s.change_entry(|e| {
            if expired {
                e.expires_at = Some(1);
            } else {
                // Its credential is the DID whose keys were revoked.
                e.did = s.held.did.clone();
            }
        })
        .await;
        let sent = s.told().await;
        assert_eq!(sent.len(), 1, "the other one alone");
        let rows = s.told_rows().await;
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].0, "failure");
        assert!(rows[0].1.contains(&format!("notTold={mine}: ")), "{rows:?}");
        let why = if expired { "expired" } else { "its own keys" };
        assert!(rows[0].1.contains(why), "{rows:?}");
        assert_eq!(rows[1].0, "success");
        assert!(rows[1].1.ends_with(&format!("toTell={other}")), "{rows:?}");
    }
}

/// A service that has messaging keys alone was never given a signing key: that
/// it is told of none is no failure. One that was given the key before it was
/// cut down may still have it.
#[tokio::test]
async fn a_service_that_never_had_the_key_is_no_failure() {
    for had in [false, true] {
        let s = Service::new().await;
        s.held
            .capabilities(vec![Capability::ContextMessagingRelease])
            .await;
        let b = s.add_operational().await;
        let key = b["keys"][0]["verificationMethod"].as_str().unwrap();
        if had {
            s.held
                .capabilities(vec![Capability::ContextSecretsRelease])
                .await;
            assert!(s.held.fetch().await.keys.contains_key(key));
            s.held
                .capabilities(vec![Capability::ContextMessagingRelease])
                .await;
        } else {
            assert!(!s.held.fetch().await.keys.contains_key(key));
        }
        s.revoke_and_stop(key).await;
        assert!(s.told().await.is_empty());
        let rows = s.told_rows().await;
        let failed = rows.iter().filter(|(o, _)| o == "failure").count();
        if had {
            assert_eq!(failed, rows.len(), "{rows:?}");
            assert!(rows[0].1.contains("messaging keys alone"), "{rows:?}");
        } else {
            assert_eq!((failed, rows.len()), (0, 1), "{rows:?}");
            assert!(rows[0].1.contains("toTell=none"), "{rows:?}");
        }
    }
}

/// Two passes at once send one notice and audit it once.
#[tokio::test]
async fn two_passes_at_once_tell_the_holder_once() {
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    s.revoke_and_stop(&added[0]).await;
    crate::messaging::push::take_pushes(s.state());
    tokio::join!(
        held_changes::tell_revoked(s.state()),
        held_changes::send_due(s.state()),
        held_changes::tell_revoked(s.state()),
        held_changes::send_due(s.state()),
    );
    let sent = crate::messaging::push::take_pushes(s.state());
    assert_eq!(sent.len(), 1);
    assert_eq!(s.told_rows().await.len(), 1);
}

/// Stopped with the notice made and not queued, the next pass sends it, and an
/// operator is not shown it as sent. One that could not be sent waits.
#[tokio::test]
async fn a_notice_counts_as_sent_once_it_is_queued() {
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    s.revoke_and_stop(&added[0]).await;
    let config = s.state().config.read().await.clone();
    let resolver = s.state().did_resolver.as_ref().unwrap();
    let deps = AppendDeps::from_app_state(s.state(), &config, resolver);
    open_owed(&deps, &export_deps(s.state())).await.unwrap();
    let id = s.revocations().await[0].change_id.clone();
    let entry = s.held.entry().await;
    let webvh = &s.state().webvh_ks;
    let made = held_change::make_notice(stores(&s.held.h), &s.held.did, &id, &entry)
        .await
        .unwrap()
        .unwrap();
    assert!(s.change(&id).await["holders"][0]["lastNoticeAt"].is_null());

    // Due at once: `due` knows of no attempt. Here it finds no transport.
    assert_eq!(s.told().await.len(), 1);
    assert!(s.change(&id).await["holders"][0]["lastNoticeAt"].is_null());
    assert!(s.told().await.is_empty(), "it was tried just now");

    held_change::noted(webvh, &s.held.did, &made.thread, true)
        .await
        .unwrap();
    assert!(s.change(&id).await["holders"][0]["lastNoticeAt"].is_string());
}

/// A service with messaging keys alone counts as one that never had the key
/// only where the record shows every bundle it had: not one that took the keys
/// another way, whose bundles were not recorded, or had more than are kept.
#[tokio::test]
async fn a_service_that_may_have_had_the_key_is_named() {
    for case in ["taken", "not recorded", "dropped"] {
        let s = Service::new().await;
        s.held
            .capabilities(vec![Capability::ContextMessagingRelease])
            .await;
        let b = s.add_operational().await;
        let key = b["keys"][0]["verificationMethod"].as_str().unwrap();
        s.held.fetch().await;
        let entry = s.held.entry().await;
        let (webvh, acl) = (&s.state().webvh_ks, &s.state().acl_ks);
        let bundles = format!("{}{}\0{entry}", held_change::BUNDLES_PREFIX, s.held.did);
        match case {
            "taken" => {
                let who = Some(s.held.auth.did.as_str());
                holder_record::record_taken(webvh, acl, &s.held.did, who, None, "trust-task")
                    .await
                    .unwrap();
            }
            "not recorded" => webvh.remove(bundles).await.unwrap(),
            _ => {
                for n in 0..8 {
                    held_change::record_released(
                        webvh,
                        &s.held.did,
                        &entry,
                        &format!("digest-{n}"),
                        100 + n,
                        &[(s.held.id("key-1"), "active")],
                    )
                    .await
                    .unwrap();
                }
            }
        }
        s.revoke_and_stop(key).await;
        assert!(s.told().await.is_empty());
        let rows = s.told_rows().await;
        assert!(rows.iter().all(|(o, _)| o == "failure"), "{case}: {rows:?}");
        assert!(
            rows[0].1.contains(&format!("notTold={entry}: ")),
            "{case}: {rows:?}"
        );
    }
}

/// Whoever took the keys and has no access entry is named as not told, also
/// beside a holder that is.
#[tokio::test]
async fn whoever_took_the_keys_without_an_entry_is_on_record_as_not_told() {
    const GONE: &str = "did:key:zGone";
    for reachable in [true, false] {
        for case in [
            "unnamed",
            "gone",
            "marker",
            "provisioned",
            "audited",
            "accounted",
        ] {
            let mut s = Service::new().await;
            let added = s.add_operational().await;
            let key = added["keys"][0]["verificationMethod"]
                .as_str()
                .unwrap()
                .to_string();
            s.held.fetch().await;
            let did = s.held.did.clone();
            if !reachable {
                // It has messaging keys alone and never had this one.
                let (webvh, entry) = (&s.state().webvh_ks, s.held.entry().await);
                let row = format!("{}{did}\0{entry}", held_change::BUNDLES_PREFIX);
                webvh.remove(row).await.unwrap();
                s.held
                    .capabilities(vec![Capability::ContextMessagingRelease])
                    .await;
                s.held.fetch().await;
            }
            let (webvh, acl) = (&s.state().webvh_ks, &s.state().acl_ks);
            match case {
                "unnamed" => holder_record::record_exported(webvh, acl, &did, None, "offline")
                    .await
                    .unwrap(),
                "gone" => {
                    entry(&s.held.h, GONE, &[CONTEXT], vec![]).await.unwrap();
                    let who = Some(GONE);
                    holder_record::record_taken(webvh, acl, &did, who, None, "trust-task")
                        .await
                        .unwrap();
                    vti_common::acl::delete_acl_entry(acl, GONE).await.unwrap();
                }
                "marker" => crate::webvh_store::mark_secrets_exported(webvh, &did, "offline")
                    .await
                    .unwrap(),
                "provisioned" => {
                    let ks = &s.state().collection_ks;
                    crate::operations::collection::mark_provisioned(ks, &did)
                        .await
                        .unwrap()
                }
                _ => {
                    // By a stranger, or by a holder that is on record.
                    let holder = case == "accounted";
                    let who = if holder {
                        s.held.auth.did.as_str()
                    } else {
                        STRANGER
                    };
                    s.exported(who, "trust-task", &key, None).await;
                    if holder {
                        holder_record::record_exported(webvh, acl, &did, Some(who), "trust-task")
                            .await
                            .unwrap();
                    }
                }
            }
            s.revoke_and_stop(&key).await;
            let sent = s.told().await;
            assert_eq!(sent.len(), usize::from(reachable), "{case}");
            let rows = s.told_rows().await;
            let what = format!("{case}, {reachable}: {rows:?}");
            let mine = format!("notTold={}: ", s.held.entry().await);
            let others = rows
                .iter()
                .filter(|(o, d)| o == "failure" && d.contains("notTold=") && !d.contains(&mine));
            assert_eq!(others.count(), usize::from(case != "accounted"), "{what}");
            let told = rows.iter().filter(|(o, _)| o == "success").count();
            assert_eq!(told, usize::from(reachable), "{what}");
            s.held.rows = Default::default();
        }
    }
}

const STRANGER: &str = "did:key:zStranger";

/// What a case of [`only_exports_and_markers_nobody_accounts_for_are_named`] has
/// on record. `Holder` is the service that is told.
enum Had {
    /// An audited export by an actor, over a channel, of a resource, with detail.
    Export(Who, &'static str, Of, Option<Of>),
    Taken(Who, Option<&'static str>, &'static str),
    Marker(&'static str),
    Provisioned,
}

#[derive(Clone, Copy)]
enum Who {
    Holder,
    Stranger,
    Nobody,
}

#[derive(Clone, Copy)]
enum Of {
    Revoked,
    Other,
    Unknown,
    Did,
}

/// Each marker, and each export of the revoked key, that the holder record does
/// not account for is on record, by its actor where there is one; no other is.
#[tokio::test]
async fn only_exports_and_markers_nobody_accounts_for_are_named() {
    use Had::*;
    use Of::*;
    use Who::*;
    const TT: &str = "trust-task";
    const PI: &str = "provision-integration";
    let export = |who, channel, of| Export(who, channel, of, None);
    let cases: Vec<(&str, Vec<Had>, Vec<&str>)> = vec![
        (
            "another credential exports after the service took the keys",
            vec![
                Taken(Holder, None, TT),
                Marker(TT),
                export(Stranger, TT, Revoked),
            ],
            vec![STRANGER],
        ),
        (
            "the holder exports",
            vec![export(Holder, TT, Revoked)],
            vec![],
        ),
        (
            "the one that took the keys exports",
            vec![
                Taken(Stranger, None, TT),
                export(Stranger, "didcomm", Revoked),
            ],
            vec![STRANGER],
        ),
        (
            "a key that stays",
            vec![export(Stranger, TT, Other)],
            vec![],
        ),
        (
            "a key not known",
            vec![export(Stranger, TT, Unknown)],
            vec![STRANGER],
        ),
        (
            "no key named",
            vec![export(Stranger, TT, Did)],
            vec![STRANGER],
        ),
        (
            "a bundle with the key",
            vec![Export(Stranger, TT, Did, Some(Revoked))],
            vec![STRANGER],
        ),
        (
            "a bundle without it",
            vec![Export(Stranger, TT, Did, Some(Other))],
            vec![],
        ),
        (
            "two exports by one actor",
            vec![
                export(Stranger, TT, Revoked),
                export(Stranger, "didcomm", Revoked),
            ],
            vec![STRANGER],
        ),
        (
            "no actor",
            vec![export(Nobody, TT, Revoked)],
            vec!["unnamed"],
        ),
        (
            "provisioning, recorded",
            vec![Taken(Holder, None, PI), export(Stranger, PI, Revoked)],
            vec![],
        ),
        (
            "provisioning, not recorded",
            vec![Taken(Holder, None, TT), export(Stranger, PI, Revoked)],
            vec![STRANGER],
        ),
        (
            "an offline export, recorded",
            vec![
                Taken(Nobody, None, "offline"),
                export(Stranger, "offline", Revoked),
            ],
            vec!["unnamed"],
        ),
        (
            "an export over another channel than the offline one",
            vec![
                Taken(Nobody, None, "offline"),
                export(Stranger, TT, Revoked),
            ],
            vec!["unnamed", STRANGER],
        ),
        (
            "the holder changed its channel",
            vec![Marker("didcomm"), Taken(Holder, None, "tsp")],
            vec![],
        ),
        (
            "an export before the records, and provisioning since",
            vec![Marker(TT), Taken(Holder, None, PI)],
            vec!["unnamed"],
        ),
        (
            "an export before the records",
            vec![Marker(TT)],
            vec!["unnamed"],
        ),
        (
            "provisioned before the records",
            vec![Provisioned],
            vec!["unnamed"],
        ),
        (
            "provisioned, recorded",
            vec![Provisioned, Taken(Holder, None, PI)],
            vec![],
        ),
        (
            "provisioned, and taken again since",
            vec![Provisioned, Marker(TT), Taken(Holder, Some("mediator"), TT)],
            vec![],
        ),
    ];
    for (case, had, expected) in cases {
        let (s, added) = Service::with_more(2).await;
        s.held.fetch().await;
        let did = s.held.did.clone();
        let who = |w| match w {
            Holder => s.held.auth.did.as_str(),
            Stranger => STRANGER,
            Nobody => "",
        };
        let of = |o| match o {
            Revoked => added[0].clone(),
            Other => added[1].clone(),
            Unknown => s.held.id("key-99"),
            Did => did.clone(),
        };
        let state = s.state();
        for h in had {
            match h {
                Export(w, channel, resource, keys) => {
                    let detail = keys.map(|k| format!("binding=x; keys={}; digest=y", of(k)));
                    s.exported(who(w), channel, &of(resource), detail).await;
                }
                Taken(w, kind, through) => {
                    let w = Some(who(w)).filter(|w| !w.is_empty());
                    let (webvh, acl) = (&state.webvh_ks, &state.acl_ks);
                    holder_record::record_taken(webvh, acl, &did, w, kind, through)
                        .await
                        .unwrap();
                }
                Marker(channel) => {
                    crate::webvh_store::mark_secrets_exported(&state.webvh_ks, &did, channel)
                        .await
                        .unwrap()
                }
                Provisioned => {
                    crate::operations::collection::mark_provisioned(&state.collection_ks, &did)
                        .await
                        .unwrap()
                }
            }
        }
        s.revoke_and_stop(&added[0]).await;
        assert_eq!(s.told().await.len(), 1, "{case}");
        let rows = s.told_rows().await;
        let failed: Vec<&str> = rows
            .iter()
            .filter(|(o, _)| o == "failure")
            .map(|(_, d)| d.as_str())
            .collect();
        assert_eq!(failed.len(), expected.len(), "{case}: {rows:?}");
        for (row, who) in failed.iter().zip(expected) {
            assert!(row.contains(&format!("notTold={who}: ")), "{case}: {row}");
        }
        match case {
            "provisioned before the records" => {
                assert!(failed[0].contains(&format!("vta holders clear {did}")));
                assert!(failed[0].contains("a service named in this same record"));
                assert!(failed[0].contains("Without --credential it also forgets"));
            }
            "a key not known" => assert!(failed[0].contains("that may include a revoked one")),
            "no actor" => assert!(failed[0].contains("passed that on to a holder listed here")),
            _ => {}
        }
        assert_eq!(rows.iter().filter(|(o, _)| o == "success").count(), 1);
    }
}

/// A service that is told of messaging keys alone, and exported the key by
/// itself, is named: its place on record does not say that it had the key.
#[tokio::test]
async fn a_holder_of_other_keys_that_exported_the_key_is_named() {
    for exported in [true, false] {
        let s = Service::new().await;
        s.held
            .capabilities(vec![Capability::ContextMessagingRelease])
            .await;
        let b = s.add_operational().await;
        let key = b["keys"][0]["verificationMethod"].as_str().unwrap();
        s.held.fetch().await;
        let holder = s.held.auth.did.as_str();
        if exported {
            s.exported(holder, "trust-task", key, None).await;
        }
        s.revoke_and_stop(key).await;
        assert!(s.told().await.is_empty());
        let rows = s.told_rows().await;
        let named = rows
            .iter()
            .any(|(o, d)| o == "failure" && d.contains(&format!("notTold={holder}: ")));
        let none = rows.iter().any(|(_, d)| d.contains("toTell=none"));
        assert_eq!((named, none), (exported, !exported), "{rows:?}");
    }
}

/// A notice that is opened and cannot be put on record is held up as one that
/// cannot be opened: audited once after an hour, and settled later.
#[tokio::test]
async fn a_notice_that_cannot_be_settled_is_on_record_after_an_hour() {
    let (s, added) = Service::with_more(1).await;
    s.held.fetch().await;
    s.revoke_and_stop(&added[0]).await;
    let (key, raw) = s.owed_rows().await.remove(0);
    assert_eq!(s.told().await.len(), 1);
    s.held.rows.0.lock().await.clear();
    let keys = &s.state().keys_ks;
    keys.insert_raw(key, raw).await.unwrap();
    let webvh = &s.state().webvh_ks;
    let row = format!("{}{}", holder_record::HOLDER_PREFIX, s.held.did);
    let whole = webvh.get_raw(row.clone()).await.unwrap();
    webvh.insert_raw(row.clone(), b"{".to_vec()).await.unwrap();

    s.told().await;
    assert!(s.told_rows().await.is_empty(), "not within the hour");
    s.change_owed(|o| o["at"] = json!(o["at"].as_i64().unwrap() - 3600))
        .await;
    for _ in 0..2 {
        s.told().await;
    }
    let rows = s.told_rows().await;
    assert!(
        matches!(&rows[..], [(o, d)] if o == "failure" && d.contains("toTell=unknown yet")),
        "{rows:?}"
    );
    match whole {
        Some(raw) => webvh.insert_raw(row, raw).await.unwrap(),
        None => webvh.remove(row).await.unwrap(),
    }
    s.told().await;
    assert!(s.owed().await.is_empty());
    assert_eq!(s.told_rows().await[1].0, "success");
}

/// An owed row that cannot be read is on record, once, and stays.
#[tokio::test]
async fn an_owed_row_that_cannot_be_read_is_on_record_once() {
    let s = Service::new().await;
    let key = format!("{REVOKED_PREFIX}{}", uuid::Uuid::new_v4());
    let keys = &s.state().keys_ks;
    keys.insert_raw(key.clone(), b"{".to_vec()).await.unwrap();
    for _ in 0..2 {
        s.told().await;
    }
    let rows = s.told_rows().await;
    assert!(
        matches!(&rows[..], [(o, d)] if o == "failure" && d.contains(&key)),
        "{rows:?}"
    );
    assert_eq!(s.owed_rows().await.len(), 1);
}
