//! `vta/dids/keys/rotate/1.6` of a role a service holds, from the request to
//! the old key's end, and `vta/dids/changes/{list,advance,abort}/0.1`
//! (CONVENTIONS §22.3, §22.8; VTI-KEY-228, VTI-KEY-229), through the handlers,
//! the reconciler's pass and the holder's own answers.

use super::*;
use crate::operations::did_webvh::key_role_append::{AppendDeps, read_head};
use crate::operations::did_webvh::key_roles_auto_retire::auto_retire_due;
use crate::operations::did_webvh::key_roles_held::{self, Step};
use crate::trust_tasks::{dids_changes, dids_keys_retire, dids_keys_rotate};
use vta_key_roles::rotate::KeySchedule;

const ROTATE_1_6: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6;
const LIST: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_1;
const ADVANCE: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_1;
const ABORT: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ABORT_0_1;
const ROTATE_1_3: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3;
const DAY: i64 = 86_400;
const RETIRE: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5;

/// A level-2 identity whose keys a service has loaded, and its administrator.
struct Service {
    held: Held,
    admin: Caller,
}

impl Service {
    async fn new() -> Self {
        let mut h = H::new().await;
        let rows = capture_audit(&mut h);
        let admin = Caller::super_admin();
        admin_entry(&h, &admin).await;
        let (did, _) = h.create(&admin).await;
        set_context_did(&h, &did).await;
        let sk = SigningKey::from_bytes(&[0x61; 32]);
        let subject = did_key(&sk).0;
        entry(
            &h,
            &subject,
            &[CONTEXT],
            vec![Capability::ContextSecretsRelease],
        )
        .await
        .unwrap();
        let auth = auth_as(&subject, Role::Initiator, &[CONTEXT]);
        let held = Held {
            h,
            did,
            sk,
            auth,
            rows,
        };
        held.fetch().await;
        Self { held, admin }
    }

    fn state(&self) -> &AppState {
        &self.held.h.state
    }

    async fn ask(&self, caller: &Caller, type_uri: &str, payload: Value) -> Value {
        let doc = doc_with(&caller.auth.did, type_uri, payload);
        let (state, auth) = (self.state(), &caller.auth);
        let out = match type_uri {
            LIST => dids_changes::handle_list(state, auth, doc).await,
            ADVANCE => dids_changes::handle_advance(state, auth, doc).await,
            ABORT => dids_changes::handle_abort(state, auth, doc).await,
            RETIRE => dids_keys_retire::handle_keys_retire(state, auth, doc).await,
            _ => dids_keys_rotate::handle_keys_rotate(state, auth, doc).await,
        };
        body(&out)
    }

    /// Preview, approve and apply a rotation of `role`: the change it starts,
    /// and the apply request.
    async fn rotate(&self, role: &str) -> (Value, Value) {
        let request = json!({ "did": self.held.did, "role": role, "reason": "yearly" });
        let b = self.ask(&self.admin, ROTATE_1_6, request.clone()).await;
        let preview = b["payload"]["expects"][0]["hint"]["preview"].clone();
        assert!(preview["previewId"].is_string(), "{b}");
        let mut apply = request;
        apply["previewId"] = preview["previewId"].clone();
        let hold = self.ask(&self.admin, ROTATE_1_6, apply.clone()).await;
        let words = hold["payload"]["expects"][0]["hint"]["reason"].as_str();
        assert!(
            words.is_some_and(|w| w.contains(&self.held.auth.did)),
            "{hold}"
        );
        self.held.h.approve(&self.admin, &hold).await;
        let b = self.ask(&self.admin, ROTATE_1_6, apply.clone()).await;
        assert_eq!(b["payload"]["outcome"], "waitingForHolder", "{b}");
        (b["payload"]["change"].clone(), apply)
    }

    async fn pass(&self) -> Vec<Step> {
        let config = self.state().config.read().await.clone();
        let resolver = self.state().did_resolver.as_ref().unwrap();
        let deps = AppendDeps::from_app_state(self.state(), &config, resolver);
        let done = key_roles_held::run(&deps).await.unwrap();
        auto_retire_due(self.state(), &deps).await.unwrap();
        done.into_iter().map(|(_, step)| step).collect()
    }

    async fn change(&self, id: &str) -> Value {
        let b = self.ask(&self.admin, LIST, json!({ "changeId": id })).await;
        b["payload"]["changes"][0].clone()
    }

    async fn head(&self) -> crate::operations::did_webvh::key_role_append::IdentityHead {
        read_head(&self.state().webvh_ks, &self.held.did)
            .await
            .unwrap()
            .unwrap()
    }

    async fn document(&self) -> Value {
        self.head().await.document
    }

    async fn lists(&self, key_id: &str) -> bool {
        let f = key_id.split_once('#').unwrap().1;
        self.document().await["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"].as_str().unwrap().ends_with(&format!("#{f}")))
    }

    /// The last notice of change `id` sent to the holder.
    async fn notice(&self, id: &str) -> Value {
        crate::trust_tasks::held_changes::send_due(self.state()).await;
        crate::messaging::push::take_pushes(self.state())
            .into_iter()
            .map(|p| p.body)
            .rfind(|b| b["payload"]["changeId"] == id)
            .expect("a notice")
    }

    async fn holder_answers(&self, id: &str, gate: &str) -> Value {
        let notice = self.notice(id).await;
        let bundle = self.held.fetch().await;
        let mut answer = json!({
            "changeId": id,
            "did": self.held.did,
            "phase": gate,
            "bundleDigest": bundle.digest,
        });
        if gate == "loaded" {
            answer["proofs"] = json!(self.held.proofs(&notice, &bundle));
        }
        self.held.send(answer).await
    }

    async fn bring_schedules_nearer(&self, rotation_id: &str, secs: i64) {
        use crate::operations::dids::role_keys::{ROTATION_RECORD_PREFIX, SCHEDULE_PREFIX};
        let ks = &self.state().keys_ks;
        for prefix in [SCHEDULE_PREFIX, ROTATION_RECORD_PREFIX] {
            for (key, raw) in ks.prefix_iter_raw(prefix).await.unwrap() {
                let mut row: Value = serde_json::from_slice(&raw).unwrap();
                if row["rotationId"] != rotation_id {
                    continue;
                }
                for t in ["switchAt", "overlapUntil", "cacheHorizonAt"] {
                    row[t] = json!(row[t].as_i64().unwrap() - secs);
                }
                ks.insert_raw(key, serde_json::to_vec(&row).unwrap())
                    .await
                    .unwrap();
            }
        }
    }

    /// Every time the change waits for comes `secs` nearer.
    async fn pass_time(&self, rotation_id: &str, secs: i64) {
        self.bring_schedules_nearer(rotation_id, secs).await;
        let key = format!("{}{}", held_change::CHANGES_PREFIX, self.held.did);
        let ks = &self.state().webvh_ks;
        let raw = ks.get_raw(key.clone()).await.unwrap().unwrap();
        let mut row: Value = serde_json::from_slice(&raw).unwrap();
        for c in row["changes"].as_array_mut().unwrap() {
            if let Some(at) = c["nextStepAfter"].as_i64() {
                c["nextStepAfter"] = json!(at - secs);
            }
        }
        ks.insert_raw(key, serde_json::to_vec(&row).unwrap())
            .await
            .unwrap();
    }

    async fn schedule(&self, key_id: &str) -> Option<KeySchedule> {
        crate::operations::dids::role_keys::schedule(&self.state().keys_ks, key_id)
            .await
            .unwrap()
    }
}

/// One pass, and the one step it takes.
macro_rules! step {
    ($s:expr, $step:pat) => {{
        let done = $s.pass().await;
        assert!(matches!(done[..], [$step]), "{done:?}");
    }};
}

fn id(change: &Value, member: &str) -> String {
    let list = change[member].as_array().unwrap();
    assert_eq!(list.len(), 1, "{change}");
    list[0].as_str().unwrap().to_string()
}

/// The whole of §22.3 with a service that answers: nothing is published before
/// it proves the new key, the old key is not removed before it uses the new
/// one, and it keeps the old one to decrypt with until its hold ends.
#[tokio::test]
async fn vti_key_228_vti_key_229_a_held_messaging_key_rotates_through_its_holder() {
    let s = Service::new().await;
    let before = s.document().await;
    let (change, apply) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    let rotation = apply["previewId"].as_str().unwrap();
    let (new, old) = (id(&change, "successors"), id(&change, "predecessors"));
    assert_eq!(change["state"], "waitingForHolder");
    assert_eq!(change["waitingFor"], "loaded");
    assert_eq!(change["holders"][0]["holder"], json!(s.held.auth.did));
    assert_eq!(change["reason"], "yearly");
    assert_eq!(s.document().await, before, "nothing is published");

    // Sent again, the request is answered with the change it started.
    let again = s.ask(&s.admin, ROTATE_1_6, apply.clone()).await;
    assert_eq!(
        again["payload"]["change"]["changeId"],
        json!(cid),
        "{again}"
    );
    step!(s, Step::Waits(_));
    assert_eq!(s.document().await, before);

    // Another change to the role waits its turn.
    let b = s
        .ask(
            &s.admin,
            ROTATE_1_6,
            json!({ "did": s.held.did, "role": "messaging" }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids:rotationInProgress", "{b}");

    let b = s.holder_answers(&cid, "loaded").await;
    assert_eq!(code(&b), "", "{b}");
    step!(s, Step::Published { .. });
    assert!(s.lists(&new).await && s.lists(&old).await);
    let c = s.change(&cid).await;
    assert_eq!(c["state"], "waitingForTime", "{c}");
    assert!(c["publishedInVersionId"].is_string());
    assert!(c["nextStepAfter"].is_string());
    let row = s.schedule(&new).await.unwrap();
    assert_eq!(row.rotation_id, rotation);
    assert!(
        row.switch_at >= crate::clock::now_secs() + DAY - 60,
        "the cache horizon"
    );

    // Published, it can only go forward.
    let b = s
        .ask(
            &s.admin,
            ABORT,
            json!({ "did": s.held.did, "changeId": cid }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids/changes/abort:alreadyPublished", "{b}");
    assert_eq!(b["payload"]["details"]["state"], "waitingForTime");

    // The switch, no earlier than the horizon.
    step!(s, Step::Waits(_));
    s.pass_time(rotation, DAY + 60).await;
    step!(s, Step::Asked(Phase::Switch));

    // The overlap ends, but the service has not switched: the old key stays,
    // whoever asks.
    s.pass_time(rotation, DAY + 60).await;
    s.pass().await;
    assert!(s.lists(&old).await, "removed under its holder");
    let retire = json!({
        "did": s.held.did,
        "verificationMethod": old,
        "acknowledgeHolderBreak": true,
    });
    let b = s.ask(&s.admin, RETIRE, retire).await;
    assert!(b.to_string().contains("vta/dids:holderNotConfirmed"), "{b}");

    let b = s.holder_answers(&cid, "switched").await;
    assert_eq!(code(&b), "", "{b}");
    s.pass().await;
    assert!(!s.lists(&old).await, "the scheduled retirement");
    step!(s, Step::Asked(Phase::Retire));
    let c = s.change(&cid).await;
    assert_eq!(c["waitingFor"], "retired", "{c}");
    assert!(c["removedInVersionId"].is_string());

    let b = s.holder_answers(&cid, "retired").await;
    assert_eq!(code(&b), "", "{b}");
    let c = s.change(&cid).await;
    assert_eq!(c["state"], "completed", "{c}");
    let met: Vec<_> = c["holders"][0]["confirmations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["gate"].clone(), c["confirmedBy"].clone()))
        .collect();
    assert_eq!(
        met,
        ["loaded", "switched", "retired"].map(|g| (json!(g), json!("holder")))
    );
    assert!(s.schedule(&new).await.is_none(), "the rotation has ended");
    // And the next one may start.
    s.rotate("messaging").await;
}

/// §22.8: a change nobody published is ended, its keys are destroyed and
/// released to nobody, and everything else stays as it was.
#[tokio::test]
async fn a_change_ended_before_it_is_published_leaves_nothing() {
    let s = Service::new().await;
    let before = s.document().await;
    let (change, _) = s.rotate("operational").await;
    let new = id(&change, "successors");
    let cid = change["changeId"].clone();
    assert!(s.held.fetch().await.keys.contains_key(&new));

    let end = json!({ "did": s.held.did, "changeId": cid, "reason": "wrong service" });
    let b = s.ask(&s.admin, ABORT, end.clone()).await;
    let ended = &b["payload"]["change"];
    assert_eq!(ended["state"], "aborted", "{b}");
    assert_eq!(ended["reason"], "wrong service");
    assert!(!s.held.fetch().await.keys.contains_key(&new));
    assert_eq!(
        key(&s.held.h, &new).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
    assert_eq!(s.document().await, before);
    // Again: the same answer.
    let b = s.ask(&s.admin, ABORT, end).await;
    assert_eq!(b["payload"]["change"]["state"], "aborted", "{b}");
    s.pass().await;
    assert_eq!(s.document().await, before);
    // Not listed among the open ones, and kept.
    let b = s.ask(&s.admin, LIST, json!({ "did": s.held.did })).await;
    assert_eq!(b["payload"]["changes"], json!([]), "{b}");
    assert_eq!(s.change(cid.as_str().unwrap()).await["state"], "aborted");
    // The role is free again.
    s.rotate("operational").await;
}

/// §22.8: an administrator's word takes the place of an answer only after a
/// step-up of its own, is kept as the administrator's, and shortens nothing.
#[tokio::test]
async fn an_administrators_word_needs_its_own_approval_and_proves_nothing() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    let say = |gate: &str| {
        json!({
            "did": s.held.did,
            "changeId": cid,
            "holder": s.held.auth.did,
            "gate": gate,
            "reason": "loaded by hand",
        })
    };
    let b = s.ask(&s.admin, ADVANCE, say("switched")).await;
    assert_eq!(code(&b), "vta/dids/changes/advance:notWaiting", "{b}");
    let hold = s.ask(&s.admin, ADVANCE, say("loaded")).await;
    let hint = &hold["payload"]["expects"][0]["hint"];
    assert!(hint["boundTo"].is_string(), "{hold}");
    assert_eq!(s.change(&cid).await["state"], "waitingForHolder");
    // Not approved, it is held again.
    let hold = s.ask(&s.admin, ADVANCE, say("loaded")).await;
    s.held.h.approve(&s.admin, &hold).await;
    // The approval is of that request alone.
    let mut other = say("loaded");
    other["reason"] = json!("something else");
    let b = s.ask(&s.admin, ADVANCE, other).await;
    assert!(b["payload"]["expects"].is_array(), "{b}");

    let b = s.ask(&s.admin, ADVANCE, say("loaded")).await;
    let c = &b["payload"]["change"]["holders"][0]["confirmations"][0];
    assert_eq!(c["confirmedBy"], "administrator", "{b}");
    assert_eq!(c["administrator"], json!(s.admin.auth.did));
    assert_eq!(c["reason"], "loaded by hand");
    // Met already: a success that changes nothing, with no step-up.
    let b = s.ask(&s.admin, ADVANCE, say("loaded")).await;
    assert_eq!(b["payload"]["change"]["state"], "waitingForTime", "{b}");
    step!(s, Step::Published { .. });
    step!(s, Step::Waits(_));
}

/// §22.8: the holder moves its own change by none of these, whatever its entry
/// allows, and neither does somebody who may not see the identity.
#[tokio::test]
async fn a_party_and_a_stranger_move_nothing() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].clone();
    let end = json!({ "did": s.held.did, "changeId": cid });

    let holder = Caller {
        sk: s.held.sk.clone(),
        auth: auth_as(&s.held.auth.did, Role::Admin, &[CONTEXT]),
    };
    for (task, payload) in [
        (ABORT, end.clone()),
        (
            ADVANCE,
            json!({
                "did": s.held.did,
                "changeId": cid,
                "holder": s.held.auth.did,
                "gate": "loaded",
                "reason": "trust me",
            }),
        ),
        (
            ROTATE_1_6,
            json!({ "did": s.held.did, "role": "operational" }),
        ),
    ] {
        let b = s.ask(&holder, task, payload).await;
        assert_eq!(code(&b), "vta/dids:partyToChange", "{task}: {b}");
    }

    let mut stranger = Caller::context_admin();
    stranger.auth.allowed_contexts = vec!["elsewhere".into()];
    let b = s.ask(&stranger, ABORT, end.clone()).await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");
    let b = s.ask(&stranger, LIST, json!({ "changeId": cid })).await;
    assert_eq!(b["payload"], json!({ "changes": [] }));

    let b = s
        .ask(
            &s.admin,
            ABORT,
            json!({ "did": s.held.did, "changeId": "urn:uuid:nope" }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids/changes:unknownChange", "{b}");
    assert_eq!(
        s.change(cid.as_str().unwrap()).await["state"],
        "waitingForHolder"
    );
}

/// `keys/rotate/1.6` item 7: a version that cannot say `waitingForHolder` is
/// refused, and so is any where somebody the VTA cannot ask has the keys. The
/// `attestation` role, which never leaves the VTA, rotates as it did.
#[tokio::test]
async fn a_role_held_elsewhere_is_refused_where_its_holder_cannot_be_asked() {
    let s = Service::new().await;
    let ask = json!({ "did": s.held.did, "role": "messaging" });
    let b = s.ask(&s.admin, ROTATE_1_3, ask.clone()).await;
    assert!(b.to_string().contains("vta/dids:heldElsewhere"), "{b}");

    crate::operations::dids::holder_record::record_taken(
        &s.state().webvh_ks,
        &s.state().acl_ks,
        &s.held.did,
        Some("did:key:zSomebodyElse"),
        None,
        "sealed",
    )
    .await
    .unwrap();
    let b = s.ask(&s.admin, ROTATE_1_6, ask).await;
    assert_eq!(code(&b), "vta/dids:heldElsewhere", "{b}");
    assert!(b["payload"]["details"]["safeSequence"].is_string());

    let b = s
        .ask(
            &s.admin,
            ROTATE_1_6,
            json!({ "did": s.held.did, "role": "attestation" }),
        )
        .await;
    assert!(b["payload"]["expects"].is_array(), "{b}");
}

/// A crash between publishing and recording it: the keys' own rows say so, and
/// the pass goes on from there. One before it publishes the same change.
#[tokio::test]
async fn a_pass_goes_on_from_wherever_the_last_one_died() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    s.holder_answers(&cid, "loaded").await;
    // Died after deciding to publish.
    held_change::begin_publish(&s.state().webvh_ks, &s.held.did, &cid)
        .await
        .unwrap();
    let c = s.change(&cid).await;
    assert_eq!(c["state"], "publishing");
    let b = s
        .ask(
            &s.admin,
            ABORT,
            json!({ "did": s.held.did, "changeId": cid }),
        )
        .await;
    assert_eq!(code(&b), "vta/dids/changes/abort:alreadyPublished", "{b}");
    step!(s, Step::Published { .. });
    let version = s.head().await.version_id;

    // Died before recording it.
    let key = format!("{}{}", held_change::CHANGES_PREFIX, s.held.did);
    let ks = &s.state().webvh_ks;
    let raw = ks.get_raw(key.clone()).await.unwrap().unwrap();
    let mut row: Value = serde_json::from_slice(&raw).unwrap();
    let c = &mut row["changes"][0];
    c["state"] = json!("publishing");
    for m in ["publishedIn", "nextStepAfter"] {
        c.as_object_mut().unwrap().remove(m);
    }
    ks.insert_raw(key, serde_json::to_vec(&row).unwrap())
        .await
        .unwrap();
    step!(s, Step::Published { .. });
    assert_eq!(s.head().await.version_id, version);
    assert_eq!(s.change(&cid).await["publishedInVersionId"], json!(version));
}

/// VTI-KEY-229, at the moment it matters: a service that took the keys after
/// the change was started is asked before anything is published, and one whose
/// entry is gone is waited for no longer. An initiator who lost their access
/// publishes nothing.
#[tokio::test]
async fn who_holds_the_keys_and_who_may_change_them_are_read_again_before_publishing() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    s.holder_answers(&cid, "loaded").await;

    let second = SigningKey::from_bytes(&[0x62; 32]);
    let subject = did_key(&second).0;
    let caps = vec![Capability::ContextSecretsRelease];
    entry(&s.held.h, &subject, &[CONTEXT], caps).await.unwrap();
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let ask = signed_v2(&s.held.h, &second, &pk.to_multibase()).await;
    let auth = auth_as(&subject, Role::Initiator, &[CONTEXT]);
    assert_eq!(code(&through_spine(&s.held.h, &auth, &ask).await), "");
    step!(s, Step::Waits(_));
    let c = s.change(&cid).await;
    assert_eq!(c["holders"].as_array().unwrap().len(), 2, "{c}");
    assert_eq!(c["state"], "waitingForHolder");

    vti_common::acl::delete_acl_entry(&s.state().acl_ks, &subject)
        .await
        .unwrap();
    vti_common::acl::delete_acl_entry(&s.state().acl_ks, &s.admin.auth.did)
        .await
        .unwrap();
    let before = s.document().await;
    step!(s, Step::Withheld(_));
    assert_eq!(s.document().await, before);
    admin_entry(&s.held.h, &s.admin).await;
    step!(s, Step::Published { .. });
}

/// The approved change or none: with its old key revoked meanwhile, nothing is
/// published and the new key is destroyed.
#[tokio::test]
async fn a_change_whose_old_key_is_gone_is_superseded() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    s.holder_answers(&cid, "loaded").await;
    edit_key(&s.held.h, &id(&change, "predecessors"), |k| {
        k.status = vta_sdk::keys::KeyStatus::Revoked;
    })
    .await;
    let before = s.document().await;
    step!(s, Step::Superseded(_));
    assert_eq!(s.document().await, before);
    assert_eq!(s.change(&cid).await["state"], "superseded");
    let new = id(&change, "successors");
    assert_eq!(
        key(&s.held.h, &new).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
    assert!(s.schedule(&new).await.is_none());
}

/// No step publishes a revoked key, or asks a holder to use one: a new key
/// revoked before it is published ends the change unpublished, and one revoked
/// after ends it before the switch.
#[tokio::test]
async fn a_revoked_new_key_is_neither_published_nor_switched_to() {
    for published in [false, true] {
        let s = Service::new().await;
        let (change, _) = s.rotate("messaging").await;
        let cid = change["changeId"].as_str().unwrap().to_string();
        s.holder_answers(&cid, "loaded").await;
        if published {
            step!(s, Step::Published { .. });
            s.pass_time(change["rotationId"].as_str().unwrap(), DAY)
                .await;
        }
        edit_key(&s.held.h, &id(&change, "successors"), |k| {
            k.status = vta_sdk::keys::KeyStatus::Revoked;
        })
        .await;
        let before = s.document().await;
        step!(s, Step::Superseded(_));
        assert_eq!(s.document().await, before, "published: {published}");
        assert_eq!(s.change(&cid).await["state"], "superseded");
        held_changes::send_due(s.state()).await;
        assert!(crate::messaging::push::take_pushes(s.state()).is_empty());
    }
}

/// The only service that held the keys leaves after the new key is published:
/// the old key stays until an administrator says what became of it.
#[tokio::test]
async fn the_old_key_stays_when_the_last_holder_leaves_before_switching() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    let rotation = change["rotationId"].as_str().unwrap().to_string();
    s.holder_answers(&cid, "loaded").await;
    step!(s, Step::Published { .. });
    s.pass_time(&rotation, DAY).await;
    step!(s, Step::Asked(Phase::Switch));
    let entry = s.held.entry().await;
    vti_common::acl::delete_acl_entry(&s.state().acl_ks, &s.held.auth.did)
        .await
        .unwrap();
    s.pass_time(&rotation, 30 * DAY).await;
    step!(s, Step::Waits(_));
    step!(s, Step::Waits(_));
    let old = id(&change, "predecessors");
    assert!(s.lists(&old).await);
    assert_eq!(s.change(&cid).await["state"], "waitingForHolder");
    held_change::advance(
        &s.state().webvh_ks,
        &s.held.did,
        held_change::Advance {
            change_id: &cid,
            entry: &entry,
            gate: Gate::Switched,
            by: None,
            reason: Some("the service is gone"),
        },
    )
    .await
    .unwrap();
    s.pass().await;
    s.pass().await;
    assert!(!s.lists(&old).await, "retired on that word");
    assert_eq!(s.change(&cid).await["state"], "completed");
}
