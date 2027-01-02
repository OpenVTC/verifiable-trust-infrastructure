//! `vta/dids/keys/rotate/1.6` of a role a service holds, from the request to
//! the old key's end, and `vta/dids/changes/{list,advance,abort}/0.1`
//! (CONVENTIONS §22.3, §22.8; VTI-KEY-228, VTI-KEY-229), through the handlers,
//! the reconciler's pass and the holder's own answers.

use super::*;
use crate::operations::did_webvh::key_role_append::{AppendDeps, read_head};
use crate::operations::did_webvh::key_roles_auto_retire::auto_retire_due;
use crate::operations::did_webvh::key_roles_held::{self, Step};
use crate::trust_tasks::{
    dids_changes, dids_keys, dids_keys_add, dids_keys_retire, dids_keys_rotate,
};
use vta_key_roles::rotate::KeySchedule;

const ROTATE_1_6: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6;
const LIST: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_1;
const ADVANCE: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_1;
const LIST_0_3: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_3;
const ADVANCE_0_3: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_3;
const ABORT: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ABORT_0_1;
const ROTATE_1_3: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3;
const KEYS_LIST: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_2;
const DAY: i64 = 86_400;
const ADD: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_4;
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
            LIST | LIST_0_3 => dids_changes::handle_list(state, auth, doc).await,
            ADVANCE | ADVANCE_0_3 => dids_changes::handle_advance(state, auth, doc).await,
            ABORT => dids_changes::handle_abort(state, auth, doc).await,
            KEYS_LIST => dids_keys::handle_keys_list(state, auth, doc).await,
            RETIRE => dids_keys_retire::handle_keys_retire(state, auth, doc).await,
            ADD => dids_keys_add::handle_keys_add(state, auth, doc).await,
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
        let done = key_roles_held::run(self.state(), &deps).await.unwrap();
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

    async fn rotation_record(&self, rotation_id: &str) -> Value {
        let row =
            crate::operations::dids::role_keys::rotation_record_key(&self.held.did, rotation_id);
        let ks = &self.state().keys_ks;
        ks.get(row).await.unwrap().expect("a rotation record")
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

#[path = "held_revocation_tests.rs"]
mod held_revocation_tests;

fn id(change: &Value, member: &str) -> String {
    let list = change[member].as_array().unwrap();
    assert_eq!(list.len(), 1, "{change}");
    list[0].as_str().unwrap().to_string()
}

/// A key delivered to its holder has no dates before it is published. The
/// identity's keys and history are listed all the same, without it, and with
/// its rotation once it is.
#[tokio::test]
async fn an_identity_is_listed_with_its_history_while_a_key_is_delivered() {
    let s = Service::new().await;
    let list = json!({ "did": s.held.did, "includeHistory": true });
    let before = s.ask(&s.admin, KEYS_LIST, list.clone()).await;
    let (change, apply) = s.rotate("messaging").await;
    let new = id(&change, "successors");

    let b = s.ask(&s.admin, KEYS_LIST, list.clone()).await;
    assert_eq!(code(&b), "", "{b}");
    assert_eq!(b["payload"]["projection"], "custody", "{b}");
    assert_eq!(b["payload"]["rotations"], before["payload"]["rotations"]);
    assert!(!b["payload"]["roles"].to_string().contains(&new), "{b}");

    let cid = change["changeId"].as_str().unwrap();
    s.holder_answers(cid, "loaded").await;
    step!(s, Step::Published { .. });
    let b = s.ask(&s.admin, KEYS_LIST, list).await;
    let rotations = b["payload"]["rotations"].to_string();
    assert!(
        rotations.contains(apply["previewId"].as_str().unwrap()),
        "{b}"
    );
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

/// §22.8: a party adds and retires no key of a role a service holds, whatever
/// its entry allows.
#[tokio::test]
async fn a_party_adds_and_retires_no_key_of_a_held_role() {
    let s = Service::new().await;
    let holder = Caller {
        sk: s.held.sk.clone(),
        auth: auth_as(&s.held.auth.did, Role::Admin, &[CONTEXT]),
    };
    let acl = &s.state().acl_ks;
    let mut e = vti_common::acl::get_acl_entry(acl, &holder.auth.did)
        .await
        .unwrap()
        .unwrap();
    e.role = Role::Admin;
    e.capabilities = vec![Capability::ContextSecretsRelease, Capability::KeyMint];
    vti_common::acl::store_acl_entry(acl, &e).await.unwrap();

    let before = s.head().await.version_id;
    let add = json!({ "did": s.held.did, "role": "operational", "keyType": "ed25519" });
    let retire = json!({
        "did": s.held.did,
        "verificationMethod": s.document().await["authentication"][0],
        "role": "operational",
        "acknowledgeHolderBreak": true,
    });
    for (task, request) in [(ADD, add), (RETIRE, retire)] {
        let b = s.ask(&holder, task, request).await;
        assert_eq!(code(&b), "permissionDenied", "{task}: {b}");
        assert!(
            b.to_string().contains("you hold the `operational` keys"),
            "{task}: {b}"
        );
    }
    assert_eq!(s.head().await.version_id, before);
}

/// §22.8: a credential that was given the identity's keys changes a held role
/// only with an approval that shows a person was there. One that never was
/// needs no more than before.
#[tokio::test]
async fn a_credential_that_took_the_keys_adds_and_retires_with_a_person_there() {
    let s = Service::new().await;
    // A service holds the role's keys, so adding one has to be acknowledged.
    let add = json!({
        "did": s.held.did,
        "role": "operational",
        "keyType": "ed25519",
        "ext": { "org.openvtc.holder-break": { "acknowledge": true } },
    });
    let hold = async |task: &str, request: &Value| {
        let b = s.ask(&s.admin, task, request.clone()).await;
        let preview = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        assert!(preview.is_string(), "{b}");
        let mut apply = request.clone();
        apply["previewId"] = preview;
        (s.ask(&s.admin, task, apply.clone()).await, apply)
    };
    let (b, apply) = hold(ADD, &add).await;
    s.held.h.approve(&s.admin, &b).await;
    let b = s.ask(&s.admin, ADD, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let added = b["payload"]["keys"][0]["verificationMethod"].clone();

    crate::operations::dids::holder_record::record_taken(
        &s.state().webvh_ks,
        &s.state().acl_ks,
        &s.held.did,
        Some(&s.admin.auth.did),
        None,
        "provision-integration",
    )
    .await
    .unwrap();
    let retire = json!({
        "did": s.held.did,
        "verificationMethod": added,
        "role": "operational",
        "acknowledgeHolderBreak": true,
    });
    for (task, request) in [(ADD, &add), (RETIRE, &retire)] {
        let (b, _) = hold(task, request).await;
        assert_eq!(code(&b), "permissionDenied", "{task}: {b}");
        assert!(b.to_string().contains("shows a person was there"), "{b}");
    }
}

/// §22.8: a party's approval of a key change counts for nothing: not where a
/// rule counts approvals, and not where one would confer a right.
#[tokio::test]
async fn a_party_approves_no_change_to_the_keys_it_holds() {
    let s = Service::new().await;
    let (party, other) = (s.held.auth.did.clone(), s.admin.auth.did.clone());
    let set = [party.clone(), other];
    let of = async |task: &str, payload: Value| {
        key_roles_held::parties_among(s.state(), task, &payload, &set)
            .await
            .unwrap()
    };
    let change = json!({ "did": s.held.did });
    for task in [
        ADD,
        RETIRE,
        ROTATE_1_6,
        ADVANCE,
        vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1,
    ] {
        assert_eq!(
            of(task, change.clone()).await,
            std::slice::from_ref(&party),
            "{task}"
        );
    }
    // Neither a reading, nor a revocation, nor an identity kept elsewhere.
    for task in [
        KEYS_LIST,
        vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5,
    ] {
        assert!(of(task, change.clone()).await.is_empty(), "{task}");
    }
    assert!(
        of(ADD, json!({ "did": "did:webvh:Qm:elsewhere.example" }))
            .await
            .is_empty()
    );
    // The holder of a change that is open is a party after its entry changed.
    let (open, _) = s.rotate("messaging").await;
    let advance = json!({ "did": s.held.did, "changeId": open["changeId"] });
    assert_eq!(of(ADVANCE, advance).await, [party]);
}

/// §22.8 at the consent gate: of two approvals a rule asks for, the one by the
/// service that holds the keys does not count; two administrators' do.
#[tokio::test]
async fn a_quorum_with_a_party_in_it_is_not_reached() {
    use crate::policy::consent;
    let s = Service::new().await;
    let state = s.state();
    let party = s.held.auth.did.clone();
    let other = another_admin();
    admin_entry(&s.held.h, &other).await;
    // Each may approve anything, so what is left to refuse is the party.
    for did in [&party, &s.admin.auth.did, &other.auth.did] {
        let mut e = vti_common::acl::get_acl_entry(&state.acl_ks, did)
            .await
            .unwrap()
            .unwrap();
        e.approve_scope = vta_sdk::acl::ApproveScope::All;
        vti_common::acl::store_acl_entry(&state.acl_ks, &e)
            .await
            .unwrap();
    }
    let rule = "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \
                \"requireConsent\", \"requireConsent\": {\"approverSet\": \"ops\", \
                \"minApprovals\": 2, \"excludeRequester\": false}}";
    let module = serde_json::from_value(json!({
        "id": "two", "name": "two", "module": rule, "appliesTo": [], "priority": 0,
        "enabled": true, "version": 1,
        "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z",
    }))
    .unwrap();
    crate::policy::storage::store_policy(&state.policy_ks, &module)
        .await
        .unwrap();
    let doc = doc_with(
        &s.admin.auth.did,
        ADD,
        json!({ "did": s.held.did, "role": "operational", "keyType": "ed25519" }),
    );
    let now = vti_common::auth::session::now_epoch();
    // Who is in the set and signed: with the party no quorum, without it one.
    for (approvers, reached) in [
        ([party, other.auth.did.clone()], false),
        ([s.admin.auth.did.clone(), other.auth.did.clone()], true),
    ] {
        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), approvers.to_vec());
        }
        consent::store_grant(
            &state.task_consent_ks,
            &consent::TaskConsentGrant {
                digest: consent::payload_digest(ADD, &doc.payload).unwrap(),
                requester_did: s.admin.auth.did.clone(),
                type_uri: ADD.into(),
                approvers: approvers.to_vec(),
                state_pin: None,
                guards: Default::default(),
                delegated_contexts: vec![],
                approval_reach: None,
                granted_at: now,
                expires_at: now + 600,
            },
        )
        .await
        .unwrap();
        let answer = crate::trust_tasks::policy_gate::policy_gate(
            state,
            &s.admin.auth,
            ADD,
            &doc,
            &mut Vec::new(),
        )
        .await
        .map(|out| body(&out).to_string());
        assert_eq!(answer.is_none(), reached, "{answer:?}");
        if let Some(answer) = answer {
            assert!(answer.contains("holds its keys does not count"), "{answer}");
        }
    }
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
    // Its entry is out, whatever its own row says.
    let end = json!({ "did": s.held.did, "changeId": cid });
    let b = s.ask(&s.admin, ABORT, end).await;
    assert_eq!(code(&b), "vta/dids/changes/abort:alreadyPublished", "{b}");
    step!(s, Step::Published { .. });
    assert_eq!(s.head().await.version_id, version);
    assert_eq!(s.change(&cid).await["publishedInVersionId"], json!(version));
}

/// A power failure takes back every record of a publication, and the log is put
/// back from the host: the published key is settled, never destroyed, whether
/// the key it replaces is still published or gone, and whoever asks first.
#[tokio::test]
async fn a_publication_whose_records_were_lost_goes_on() {
    for (old_is_gone, ended_first, n) in [
        (false, false, 1),
        (true, false, 1),
        (false, true, 1),
        (false, false, 2),
    ] {
        let s = Service::new().await;
        for _ in 1..n {
            s.add_key("messaging", "x25519").await;
        }
        let (change, _) = s.rotate("messaging").await;
        let cid = change["changeId"].as_str().unwrap().to_string();
        let rotation = change["rotationId"].as_str().unwrap().to_string();
        let ids = |member: &str| -> Vec<String> {
            serde_json::from_value(change[member].clone()).unwrap()
        };
        let (news, olds) = (ids("successors"), ids("predecessors"));
        assert_eq!((news.len(), olds.len()), (n, n));
        let (new, old) = (news[0].clone(), olds[0].clone());
        let changes = format!("{}{}", held_change::CHANGES_PREFIX, s.held.did);
        let state = s.state();
        let stored = async |ks: &vti_common::store::KeyspaceHandle| -> Rows {
            let rows = ks.prefix_iter_raw("").await.unwrap();
            rows.into_iter()
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .collect()
        };
        let (keys, plans) = (stored(&state.keys_ks).await, s.plan_rows().await);
        let change_row = state.webvh_ks.get_raw(changes.clone()).await.unwrap();

        s.holder_answers(&cid, "loaded").await;
        step!(s, Step::Published { .. });
        let version = s.head().await.version_id;
        let record = s.rotation_record(&rotation).await;
        if old_is_gone {
            s.pass_time(&rotation, DAY + 60).await;
            step!(s, Step::Asked(_));
            s.pass_time(&rotation, DAY + 60).await;
            s.holder_answers(&cid, "switched").await;
            s.pass().await;
            assert!(!s.lists(&old).await);
        }

        // Everything but the log is as it was when the key was delivered.
        for (ks, before) in [(&state.keys_ks, &keys), (&state.dids_plans_ks, &plans)] {
            for (k, _) in stored(ks).await {
                ks.remove(k).await.unwrap();
            }
            for (k, v) in before {
                ks.insert_raw(k.clone(), v.clone()).await.unwrap();
            }
        }
        let row = change_row.unwrap().to_vec();
        state.webvh_ks.insert_raw(changes, row).await.unwrap();
        assert!(s.schedule(&new).await.unwrap().is_unpublished());
        if old_is_gone {
            use crate::operations::did_webvh::key_recovery::{LOOK_AHEAD, Stores, look, recover};
            let stores = Stores {
                webvh_ks: &state.webvh_ks,
                keys_ks: &state.keys_ks,
                contexts_ks: &state.contexts_ks,
                plans_ks: &state.dids_plans_ks,
            };
            let engine = &state.key_engine;
            let found = look(stores, engine, &s.held.did, LOOK_AHEAD).await.unwrap();
            assert_eq!(found.gone, std::slice::from_ref(&old));
            recover(&state.keys_ks, &found).await.unwrap();
        }

        if ended_first {
            let end = json!({ "did": s.held.did, "changeId": cid });
            let b = s.ask(&s.admin, ABORT, end).await;
            assert_eq!(code(&b), "vta/dids/changes/abort:alreadyPublished", "{b}");
        }
        step!(s, Step::Published { .. });
        let now = crate::clock::now_secs();
        let first = s.schedule(&new).await.unwrap();
        for (new, old) in news.iter().zip(&olds) {
            let row = s.schedule(new).await.unwrap();
            assert_eq!(row.started_in_version_id, version);
            assert_eq!(row.switch_at <= now, old_is_gone, "{row:?}");
            assert_eq!(row.switch_at, first.switch_at);
            assert_eq!(s.schedule(old).await.is_some(), !old_is_gone);
        }
        let again = s.rotation_record(&rotation).await;
        for m in [
            "predecessors",
            "successors",
            "startedInVersionId",
            "startedAt",
        ] {
            assert_eq!(again[m], record[m], "{m}: {again}");
        }
        let c = s.change(&cid).await;
        assert_eq!(c["state"], "waitingForTime", "{c}");
        assert_eq!(c["publishedInVersionId"], json!(version));
        let active = vta_sdk::keys::KeyStatus::Active;
        assert_eq!(key(&s.held.h, &new).await.status, active);
        if !old_is_gone {
            s.pass_time(&rotation, DAY + 60).await;
        }
        step!(s, Step::Asked(Phase::Switch));
        s.holder_answers(&cid, "switched").await;
        if old_is_gone {
            step!(s, Step::Asked(Phase::Retire));
        }
    }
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

/// The whole way, for an administrator with the claims a session has: each step
/// asks for its entry, and the VTA goes on without a request on that entry alone.
#[tokio::test]
async fn a_context_administrators_rotation_runs_to_its_end() {
    let s = Service::new().await;
    let sk = SigningKey::from_bytes(&[0x51; 32]);
    let mut auth = auth_as(&did_key(&sk).0, Role::Admin, &[CONTEXT]);
    auth.session_id = "session".into();
    auth.amr = vec!["did".into()];
    let who = Caller { sk, auth };
    admin_entry(&s.held.h, &who).await;
    let ask = async |payload: Value| {
        let asked = s.ask(&who, ROTATE_1_6, payload);
        crate::auth::standing::on_entry(s.state(), &who.auth, || asked).await
    };

    let mut apply = json!({ "did": s.held.did, "role": "messaging" });
    let b = ask(apply.clone()).await;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let rotation = apply["previewId"].as_str().expect("a preview").to_string();
    let hold = ask(apply.clone()).await;
    s.held.h.approve(&who, &hold).await;
    let b = ask(apply).await;
    assert_eq!(b["payload"]["outcome"], "waitingForHolder", "{b}");
    let change = b["payload"]["change"].clone();
    let cid = change["changeId"].as_str().unwrap().to_string();
    let (new, old) = (id(&change, "successors"), id(&change, "predecessors"));

    s.holder_answers(&cid, "loaded").await;
    step!(s, Step::Published { .. });
    assert!(s.lists(&new).await && s.lists(&old).await);
    s.pass_time(&rotation, DAY + 60).await;
    step!(s, Step::Asked(_));
    s.pass_time(&rotation, DAY + 60).await;
    s.holder_answers(&cid, "switched").await;
    s.pass().await;
    assert!(s.lists(&new).await && !s.lists(&old).await);
}

/// Moving a key change takes the rights any change to a DID's keys does: the
/// administrator's word and the end of a change ask for them, and so does the
/// entry the VTA publishes for the administrator who started it.
#[tokio::test]
async fn an_administrator_without_the_right_to_mint_moves_no_key_change() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    let narrowed = async |whose: &Caller| {
        let mut e = admin_entry(&s.held.h, whose).await;
        e.capabilities = vec![Capability::VaultRead];
        vti_common::acl::store_acl_entry(&s.state().acl_ks, &e)
            .await
            .unwrap();
    };

    let mut other = Caller::context_admin();
    other.auth.session_id = "session".into();
    other.auth.amr = vec!["did".into()];
    narrowed(&other).await;
    let end = json!({ "did": s.held.did, "changeId": cid });
    let mut word = end.clone();
    word["holder"] = json!(s.held.auth.did);
    word["gate"] = json!("loaded");
    word["reason"] = json!("loaded by hand");
    for (task, payload) in [(ADVANCE, word), (ABORT, end)] {
        let asked = s.ask(&other, task, payload);
        let b = crate::auth::standing::on_entry(s.state(), &other.auth, || asked).await;
        assert_eq!(code(&b), "permissionDenied", "{task}: {b}");
        assert!(b.to_string().contains("key-mint"), "{task}: {b}");
    }
    assert_eq!(s.change(&cid).await["state"], "waitingForHolder");

    s.holder_answers(&cid, "loaded").await;
    narrowed(&s.admin).await;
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

// ── Stopped halfway, two at once, and nobody left to finish ─────────────────

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

impl Service {
    async fn plan_rows(&self) -> Rows {
        let rows = self.state().dids_plans_ks.prefix_iter_raw("").await;
        rows.unwrap()
            .into_iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect()
    }

    /// The plans as they were: an apply that died before it spent its plan.
    async fn restore_plans(&self, rows: &Rows) {
        let ks = &self.state().dids_plans_ks;
        for (k, v) in rows {
            ks.insert_raw(k.clone(), v.clone()).await.unwrap();
        }
    }

    /// `by` previews a rotation of `role` and approves it: the request that
    /// applies it.
    async fn approved(&self, by: &Caller, role: &str) -> Value {
        let mut apply = json!({ "did": self.held.did, "role": role, "reason": "yearly" });
        let b = self.ask(by, ROTATE_1_6, apply.clone()).await;
        apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
        let hold = self.ask(by, ROTATE_1_6, apply.clone()).await;
        self.held.h.approve(by, &hold).await;
        apply
    }

    /// A started rotation whose apply died before it spent its plan.
    async fn rotate_unspent(&self, role: &str) -> (Value, Value) {
        let apply = self.approved(&self.admin, role).await;
        let rows = self.plan_rows().await;
        let b = self.ask(&self.admin, ROTATE_1_6, apply.clone()).await;
        assert_eq!(b["payload"]["outcome"], "waitingForHolder", "{b}");
        self.restore_plans(&rows).await;
        (b["payload"]["change"].clone(), apply)
    }

    /// The change was never opened.
    async fn forget_changes(&self) {
        let row = format!("{}{}", held_change::CHANGES_PREFIX, self.held.did);
        self.state().webvh_ks.remove(row).await.unwrap();
    }

    /// The sweep of plans, `secs` from now.
    async fn sweep_in(&self, secs: i64) -> crate::operations::dids::plans::SweepReport {
        crate::operations::dids::plans::sweep(
            &self.state().dids_plans_ks,
            &self.state().keys_ks,
            &self.state().audit_sink,
            crate::clock::now_secs() + secs,
        )
        .await
        .unwrap()
    }

    /// The holder's entry goes, and the record of what it holds with it.
    async fn holder_leaves(&self) {
        vti_common::acl::delete_acl_entry(&self.state().acl_ks, &self.held.auth.did)
            .await
            .unwrap();
        let config = self.state().config.read().await.clone();
        let resolver = self.state().did_resolver.as_ref().unwrap();
        let deps = AppendDeps::from_app_state(self.state(), &config, resolver);
        let by = crate::operations::dids::holder_record::Correction {
            actor: "operator",
            channel: "offline",
            reason: "gone",
        };
        let cleared = crate::operations::dids::holder_record::clear(
            deps.guard_stores(),
            &self.held.did,
            None,
            by,
        );
        // `NotFound`: nothing says any more that somebody holds them.
        match cleared.await {
            Ok(_) | Err(crate::error::AppError::NotFound(_)) => {}
            Err(e) => panic!("{e}"),
        }
    }

    async fn is_destroyed(&self, key_id: &str) -> bool {
        key(&self.held.h, key_id).await.status == vta_sdk::keys::KeyStatus::Revoked
            && self.schedule(key_id).await.is_none()
    }

    /// The keys made for a holder and published by nothing yet.
    async fn staged(&self) -> Vec<String> {
        crate::operations::dids::role_keys::unpublished_successors(&self.state().keys_ks)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.key_id)
            .collect()
    }
}

fn another_admin() -> Caller {
    let sk = SigningKey::from_bytes(&[0x7a; 32]);
    let did = did_key(&sk).0;
    Caller {
        auth: auth_as(&did, Role::Admin, &[]),
        sk,
    }
}

/// Stopped after the key was made and before its change was opened: the key is
/// given to nobody, and goes once its plan has lapsed.
#[tokio::test]
async fn a_key_whose_change_was_never_opened_is_given_to_nobody_and_destroyed() {
    let s = Service::new().await;
    let (change, _) = s.rotate_unspent("messaging").await;
    let new = id(&change, "successors");
    s.forget_changes().await;

    assert!(!s.held.fetch().await.keys.contains_key(&new), "given out");
    s.pass().await;
    assert!(!s.is_destroyed(&new).await, "its request may still resume");
    let swept = s.sweep_in(400 * DAY).await;
    assert!(swept.kept.is_empty(), "{swept:?}");
    assert!(s.plan_rows().await.is_empty());
    s.pass().await;
    assert!(s.is_destroyed(&new).await);
    assert!(!s.held.fetch().await.keys.contains_key(&new));
    s.rotate("messaging").await;
}

/// The same, where the request is sent again: it goes on.
#[tokio::test]
async fn a_delivery_that_died_before_its_change_was_opened_resumes() {
    let s = Service::new().await;
    let (change, apply) = s.rotate_unspent("messaging").await;
    s.forget_changes().await;
    let b = s.ask(&s.admin, ROTATE_1_6, apply).await;
    let c = &b["payload"]["change"];
    assert_eq!(id(c, "successors"), id(&change, "successors"), "{b}");
    let cid = c["changeId"].as_str().unwrap();
    s.holder_answers(cid, "loaded").await;
    step!(s, Step::Published { .. });
}

/// While the request that made a key is still running, no pass and no sweep
/// destroys it, however late: its plan is claimed.
#[tokio::test]
async fn a_pass_leaves_the_key_of_a_running_request_alone() {
    let s = Service::new().await;
    let (change, _) = s.rotate_unspent("messaging").await;
    let new = id(&change, "successors");
    s.forget_changes().await;
    let rows: Rows = s
        .plan_rows()
        .await
        .into_iter()
        .filter(|(k, _)| k.starts_with(b"plan:"))
        .map(|(k, v)| {
            let mut plan: Value = serde_json::from_slice(&v).unwrap();
            if plan["previewId"] == change["rotationId"] {
                plan["state"] = json!({ "state": "applying", "since": crate::clock::now_secs() });
            }
            (k, serde_json::to_vec(&plan).unwrap())
        })
        .collect();
    s.restore_plans(&rows).await;
    for _ in 0..2 {
        s.pass().await;
        s.sweep_in(400 * DAY).await;
    }
    assert!(!s.is_destroyed(&new).await);
    assert!(
        !s.held.fetch().await.keys.contains_key(&new),
        "nor given out"
    );
}

/// Passes that run all the while a rotation starts take nothing from it.
#[tokio::test]
async fn passes_beside_a_starting_rotation_take_nothing_from_it() {
    let s = Service::new().await;
    let apply = s.approved(&s.admin, "messaging").await;
    let done = std::sync::atomic::AtomicBool::new(false);
    let start = async {
        let b = s.ask(&s.admin, ROTATE_1_6, apply).await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        b
    };
    let passes = async {
        while !done.load(std::sync::atomic::Ordering::SeqCst) {
            s.pass().await;
            s.sweep_in(0).await;
            tokio::task::yield_now().await;
        }
    };
    let (b, ()) = tokio::join!(start, passes);
    let new = id(&b["payload"]["change"], "successors");
    s.pass().await;
    assert_eq!(s.staged().await, std::slice::from_ref(&new));
    assert!(s.held.fetch().await.keys.contains_key(&new));
}

/// Stopped after the change was opened and before its plan was spent: the
/// change goes on, and its plan does not stay behind.
#[tokio::test]
async fn an_unspent_plan_of_an_open_change_holds_nothing_up() {
    let s = Service::new().await;
    let (change, _) = s.rotate_unspent("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    s.holder_answers(&cid, "loaded").await;
    step!(s, Step::Published { .. });
    assert!(s.lists(&id(&change, "successors")).await);
    let swept = s.sweep_in(400 * DAY).await;
    assert!(swept.kept.is_empty(), "{swept:?}");
    assert!(s.plan_rows().await.is_empty());
}

/// Two administrators at once: one change, and the other's key is destroyed.
#[tokio::test]
async fn of_two_rotations_started_at_once_one_leaves_nothing() {
    let s = Service::new().await;
    let other = another_admin();
    admin_entry(&s.held.h, &other).await;
    let a = s.approved(&s.admin, "messaging").await;
    let b = s.approved(&other, "messaging").await;
    let (a, b) = tokio::join!(s.ask(&s.admin, ROTATE_1_6, a), s.ask(&other, ROTATE_1_6, b));
    let started: Vec<_> = [&a, &b]
        .into_iter()
        .filter(|x| x["payload"]["outcome"] == "waitingForHolder")
        .collect();
    assert_eq!(started.len(), 1, "{a}\n{b}");
    let new = id(&started[0]["payload"]["change"], "successors");
    assert_eq!(s.staged().await, std::slice::from_ref(&new));
    assert!(s.held.fetch().await.keys.contains_key(&new));
}

/// The same, stopped where the second was refused: its key is there, its
/// change is not. The first is not disturbed.
#[tokio::test]
async fn the_key_of_a_refused_second_rotation_is_given_to_nobody() {
    let s = Service::new().await;
    let other = another_admin();
    admin_entry(&s.held.h, &other).await;
    let first = s.approved(&s.admin, "messaging").await;
    let second = s.approved(&other, "messaging").await;
    let b = s.ask(&s.admin, ROTATE_1_6, first).await;
    let new = id(&b["payload"]["change"], "successors");

    let config = s.state().config.read().await.clone();
    let resolver = s.state().did_resolver.as_ref().unwrap();
    let deps = AppendDeps::from_app_state(s.state(), &config, resolver);
    let plans = crate::operations::dids::plans::PlanStore::new(&s.state().dids_plans_ks);
    let preview = second["previewId"].as_str().unwrap();
    let plan = plans.get(preview).await.unwrap().unwrap();
    let role = serde_json::from_value(json!("messaging")).unwrap();
    let head = s.head().await;
    let holders = vec![s.held.entry().await];
    let no = key_roles_held::deliver(&deps, &plan, &head, &s.held.did, role, holders, None).await;
    assert!(no.is_err(), "a second change of the role: {no:?}");
    let staged = s.staged().await;
    let lost = staged.into_iter().find(|k| *k != new).unwrap();
    let given = s.held.fetch().await;
    assert!(given.keys.contains_key(&new) && !given.keys.contains_key(&lost));
    s.sweep_in(400 * DAY).await;
    s.pass().await;
    assert!(s.is_destroyed(&lost).await);
    assert_eq!(s.staged().await, [new]);
}

/// A destroyed key is never published: the request of an ended change, sent
/// again while its plan was still there, starts nothing, whoever holds the
/// keys by then.
#[tokio::test]
async fn the_request_of_an_ended_change_publishes_nothing_when_sent_again() {
    for leaves in [false, true] {
        let s = Service::new().await;
        let (change, apply) = s.rotate_unspent("messaging").await;
        let new = id(&change, "successors");
        let end = json!({ "did": s.held.did, "changeId": change["changeId"] });
        let b = s.ask(&s.admin, ABORT, end).await;
        assert_eq!(b["payload"]["change"]["state"], "aborted", "{b}");
        if leaves {
            s.holder_leaves().await;
        }
        let before = s.document().await;
        for _ in 0..2 {
            let b = s.ask(&s.admin, ROTATE_1_6, apply.clone()).await;
            assert_eq!(code(&b), "vta/dids:previewStale", "leaves={leaves} {b}");
        }
        assert_eq!(s.document().await, before, "leaves={leaves}");
        assert!(s.is_destroyed(&new).await);
        assert!(s.plan_rows().await.is_empty());
    }
}

/// The same with the change still open: it is answered with that change, which
/// alone publishes the key.
#[tokio::test]
async fn the_request_of_an_open_change_never_publishes_past_it() {
    let s = Service::new().await;
    let (change, apply) = s.rotate_unspent("messaging").await;
    s.holder_leaves().await;
    let before = s.document().await;
    let b = s.ask(&s.admin, ROTATE_1_6, apply.clone()).await;
    let again = &b["payload"]["change"]["changeId"];
    assert_eq!(*again, change["changeId"], "{b}");
    assert_eq!(s.document().await, before);
    // Its approval was the first administrator's.
    let other = another_admin();
    admin_entry(&s.held.h, &other).await;
    let b = s.ask(&other, ROTATE_1_6, apply).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
}

/// The last check, where the entry is signed: a plan with a key that is out of
/// force, or that only a change may publish, is refused however it got there.
#[tokio::test]
async fn an_entry_with_a_key_it_may_not_publish_is_never_signed() {
    for destroyed in [true, false] {
        let s = Service::new().await;
        let (change, apply) = s.rotate_unspent("messaging").await;
        let new = id(&change, "successors");
        if destroyed {
            let end = json!({ "did": s.held.did, "changeId": change["changeId"] });
            s.ask(&s.admin, ABORT, end).await;
        }
        s.holder_leaves().await;
        // Nothing is left that ties the request to its change.
        s.forget_changes().await;
        let before = s.document().await;
        let b = s.ask(&s.admin, ROTATE_1_6, apply).await;
        assert_eq!(
            code(&b),
            "vta/dids:previewStale",
            "destroyed={destroyed} {b}"
        );
        assert_eq!(s.document().await, before);
        s.pass().await;
        assert!(s.is_destroyed(&new).await, "destroyed={destroyed}");
    }
}

/// Decided on for publishing, not signed, and its administrator is gone:
/// another one ends it, and nobody with less authority does.
#[tokio::test]
async fn a_change_nobody_can_publish_any_more_is_ended_by_another_administrator() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    let new = id(&change, "successors");
    s.holder_answers(&cid, "loaded").await;
    held_change::begin_publish(&s.state().webvh_ks, &s.held.did, &cid)
        .await
        .unwrap();
    vti_common::acl::delete_acl_entry(&s.state().acl_ks, &s.admin.auth.did)
        .await
        .unwrap();
    let done = s.pass().await;
    assert!(
        matches!(&done[..], [Step::Withheld(why)] if why.contains("changes/abort")),
        "{done:?}"
    );

    let end = json!({ "did": s.held.did, "changeId": cid, "reason": "nobody to finish it" });
    let mut lesser = another_admin();
    for (role, contexts) in [
        (Role::Initiator, &[CONTEXT][..]),
        (Role::Admin, &["another-context"][..]),
    ] {
        lesser.auth = auth_as(&lesser.auth.did, role, contexts);
        let b = s.ask(&lesser, ABORT, end.clone()).await;
        assert!(b["payload"]["change"].is_null(), "{b}");
        let open = held_change::changes(&s.state().webvh_ks, &s.held.did)
            .await
            .unwrap();
        assert!(open.iter().any(|c| c.change_id == cid && c.state.is_open()));
    }

    let other = another_admin();
    admin_entry(&s.held.h, &other).await;
    let before = s.document().await;
    let b = s.ask(&other, ABORT, end).await;
    assert_eq!(b["payload"]["change"]["state"], "aborted", "{b}");
    assert!(s.is_destroyed(&new).await);
    s.pass().await;
    assert_eq!(s.document().await, before);
}

/// An entry that was signed may be out, whatever the host said: while its plan
/// is all that knows of it, the change is not ended. Asked past the handler's
/// own look, under the identity's update lock, the answer is the same.
#[tokio::test]
async fn a_change_whose_entry_only_its_plan_knows_of_is_not_ended() {
    let s = Service::new().await;
    let (change, _) = s.rotate("messaging").await;
    let cid = change["changeId"].as_str().unwrap().to_string();
    let new = id(&change, "successors");
    s.holder_answers(&cid, "loaded").await;

    // The entry is signed and held by its plan, and its host does not answer:
    // nothing else knows of it.
    let webvh = &s.state().webvh_ks;
    let mut record = s.head().await.record;
    record.server_id = "unreachable".into();
    crate::webvh_store::store_did(webvh, &record).await.unwrap();
    step!(s, Step::Waits(_));
    let signed: Rows = s
        .plan_rows()
        .await
        .into_iter()
        .filter(|(_, v)| {
            serde_json::from_slice::<vta_key_roles::plan::Plan>(v)
                .is_ok_and(|p| p.holds_signed_entry())
        })
        .collect();
    assert_eq!(signed.len(), 1, "the plan holds its signed entry");
    assert!(!s.lists(&new).await && s.schedule(&new).await.unwrap().is_unpublished());
    let end = json!({ "did": s.held.did, "changeId": cid });
    let config = s.state().config.read().await.clone();
    let resolver = s.state().did_resolver.as_ref().unwrap();
    let deps = AppendDeps::from_app_state(s.state(), &config, resolver);
    for prefix in ["plan:", "quarantine:"] {
        let (k, v) = &signed[0];
        let id = std::str::from_utf8(k).unwrap().split_once(':').unwrap().1;
        s.state().dids_plans_ks.remove(k.clone()).await.unwrap();
        s.restore_plans(&vec![(format!("{prefix}{id}").into_bytes(), v.clone())])
            .await;
        let b = s.ask(&s.admin, ABORT, end.clone()).await;
        assert_eq!(code(&b), "vta/dids/changes/abort:alreadyPublished", "{b}");
        let c = held_change::changes(webvh, &s.held.did).await.unwrap();
        let c = c.iter().find(|c| c.change_id == cid).unwrap();
        let no = key_roles_held::abort(&deps, &s.held.did, c, None).await;
        assert!(
            matches!(no, Err(held_change::StepRefusal::AlreadyPublished(_))),
            "{prefix} {no:?}"
        );
    }
}
