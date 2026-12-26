//! `vta/dids/keys/revoke/1.1`, `1.2` and `1.3` end to end through the handler, over
//! identities `vta/dids/create/1.3` created and roles `keys/add` and
//! `keys/rotate` changed (key-roles plan, step 10c; CONVENTIONS §6.4, §7, §9,
//! §12). A child of the rotation tests, whose harness it shares.

use serde_json::{Value, json};

use super::*;
use crate::operations::key_custody::key_out_of_force;

const REVOKE: &str = "https://trusttasks.org/spec/vta/dids/keys/revoke/1.2";
const SINCE: &str = "2026-01-01T00:00:00Z";

async fn call_revoke(h: &H, caller: &Caller, payload: Value) -> Value {
    body(
        &crate::trust_tasks::dids_keys_revoke::handle_keys_revoke(
            &h.state,
            &caller.auth,
            doc_with(&caller.auth.did, REVOKE, payload),
        )
        .await,
    )
}

/// Preview (held), approve and apply a revocation: the held preview and the
/// applied response.
async fn revoke(h: &H, caller: &Caller, payload: Value) -> (Value, Value) {
    h.through(caller, payload, |p| call_revoke(h, caller, p))
        .await
}

async fn dry(h: &H, caller: &Caller, mut payload: Value) -> Value {
    payload["dryRun"] = json!(true);
    call_revoke(h, caller, payload).await
}

async fn in_force(h: &H, key_id: &str) -> bool {
    key_out_of_force(&h.state.keys_ks, key_id).await.is_none()
}

async fn has_schedule(h: &H, key_id: &str) -> bool {
    schedule(&h.state.keys_ks, key_id).await.unwrap().is_some()
}

fn method<'a>(doc: &'a Value, id: &str) -> Option<&'a Value> {
    doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
}

/// An `operational` key `keys/add` added to `did`.
async fn added_operational(h: &H, sa: &Caller, did: &str) -> String {
    let applied = h
        .add(
            sa,
            json!({ "did": did, "role": "operational", "keyType": "ed25519" }),
        )
        .await;
    applied["keys"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A rotation of `did`'s `operational` key: the predecessor, the successor,
/// the rotation id and its switch.
async fn rotated(h: &H, sa: &Caller, did: &str) -> (String, String, String, i64) {
    let old = role_ids(&h.head(did).await.document, "operational")[0].clone();
    let (_, applied) = h
        .rotate(sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let r = &applied["rotation"];
    (
        old,
        r["successors"][0].as_str().unwrap().to_string(),
        r["rotationId"].as_str().unwrap().to_string(),
        rfc3339_secs(&r["activatesAt"]),
    )
}

/// CONVENTIONS §9.1, VTI-KEY-121, VTI-KEY-123, VTI-KEY-126, *Conformance*
/// items 1 and 3: the revoked method leaves its relationship and `keyRoles`
/// and stays in `verificationMethod` with `revoked` set to `compromisedSince`,
/// preview equals apply, the entry moves the update key — and the key's record
/// is revoked with the change, so it is used for nothing at any door, never to
/// return, and stays listed in later versions.
#[tokio::test]
async fn vti_key_126_a_revoked_key_stays_listed_with_revoked_and_is_used_for_nothing() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let at = h.head(&did).await.version_id;
    let (preview, applied) = revoke(
        &h,
        &sa,
        json!({
            "did": did,
            "role": "operational",
            "verificationMethod": added,
            "compromisedSince": SINCE,
            "expectedVersionId": at,
            "reason": "host intrusion",
        }),
    )
    .await;
    let preview = &preview["preview"];
    assert_eq!(
        ops(preview),
        ["revokeKey", "rotateUpdateKey", "commitUpdateKey"],
        "another key is in use: no replacement"
    );
    let after = h.head(&did).await;
    assert_eq!(after.document, preview["document"], "preview equals apply");
    assert_eq!(applied["newVersionId"], after.version_id.as_str());
    let m = method(&after.document, &added).expect("kept in verificationMethod");
    assert_eq!(m["revoked"], SINCE);
    assert!(!role_ids(&after.document, "operational").contains(&added));
    assert!(
        !after.document["assertionMethod"]
            .to_string()
            .contains(&added)
    );
    let key = &applied["keys"][0];
    assert_eq!(key["state"], "revoked");
    assert_eq!(key["compromisedSince"], SINCE);
    assert!(applied.get("rotation").is_none());
    assert_eq!(
        record(&h, &added).await.status,
        vta_sdk::keys::KeyStatus::Revoked,
        "the record goes with the change"
    );
    every_door_refuses(&h, &sa, &did, &added).await;
    // Revoked, it is in no role: not revoked again.
    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": added, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids:keyNotFound", "{b}");
    // Kept in every later version (VTI-KEY-127), never brought back.
    h.add(
        &sa,
        json!({ "did": did, "role": "operational", "keyType": "ed25519" }),
    )
    .await;
    let later = h.head(&did).await;
    assert_eq!(method(&later.document, &added).unwrap()["revoked"], SINCE);
    assert!(!in_force(&h, &added).await);
    let audit = h.audit_text().await;
    assert!(audit.contains("did.keys.revoke"));
    assert!(audit.contains("compromisedSince=2026-01-01T00:00:00Z"));
}

/// CONVENTIONS §9.3: revoking a role's only key in use publishes a
/// replacement, at a fresh path, active at once; and the caller may ask for
/// one anyway.
#[tokio::test]
async fn conventions_9_3_a_roles_only_key_is_replaced_in_the_same_change() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let only = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    let before = record(&h, &only).await;
    let (preview, applied) = revoke(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": only, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(
        ops(&preview["preview"]),
        ["revokeKey", "addKey", "rotateUpdateKey", "commitUpdateKey"]
    );
    let after = h.head(&did).await;
    let ids = role_ids(&after.document, "operational");
    assert_eq!(ids.len(), 1);
    let replacement = &ids[0];
    assert_ne!(replacement, &only);
    assert!(in_force(&h, replacement).await, "active at once");
    assert_ne!(
        record(&h, replacement).await.derivation_path,
        before.derivation_path,
        "never the revoked key's path"
    );
    assert!(
        applied["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["state"] == "active" && k["verificationMethod"] == replacement.as_str())
    );
    assert!(h.audit_text().await.contains("replaced=true"));

    // Asked for, with another key in use.
    let second = added_operational(&h, &sa, &did).await;
    let b = dry(
        &h,
        &sa,
        json!({
            "did": did, "role": "operational", "verificationMethod": second,
            "compromisedSince": SINCE, "replacement": { "keyType": "ed25519" },
        }),
    )
    .await;
    assert_eq!(
        ops(&b["payload"]["preview"]),
        ["revokeKey", "addKey", "rotateUpdateKey", "commitUpdateKey"],
        "{b}"
    );
}

/// VTI-KEY-182, CONVENTIONS §6.4: revoking a rotation's staged predecessor
/// aborts the rotation in the change that revokes it — both schedule rows
/// ended in the activating batch — and its staged successor leaves the
/// document with it, so it never activates; the role keeps a replacement.
#[tokio::test]
async fn vti_key_182_a_staged_successor_of_a_revoked_key_never_activates() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (old, new, rotation_id, switch) = rotated(&h, &sa, &did).await;
    let (preview, applied) = revoke(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": old, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(
        ops(&preview["preview"]),
        [
            "revokeKey",
            "retireKey",
            "addKey",
            "rotateUpdateKey",
            "commitUpdateKey"
        ]
    );
    assert_eq!(applied["rotation"]["rotationId"], rotation_id.as_str());
    assert_eq!(applied["rotation"]["state"], "aborted");
    assert!(!has_schedule(&h, &old).await && !has_schedule(&h, &new).await);
    let doc = h.head(&did).await.document;
    assert!(method(&doc, &new).is_none(), "the staged successor is gone");
    assert_eq!(method(&doc, &old).unwrap()["revoked"], SINCE);
    // Past the switch it would have had, nothing activates it.
    let now = affinidi_time::unix_seconds(crate::clock::now());
    h.advance(&rotation_id, switch - now + 1).await;
    assert!(!in_force(&h, &new).await && !in_force(&h, &old).await);
    let ids = role_ids(&doc, "operational");
    assert_eq!(ids.len(), 1);
    assert!(in_force(&h, &ids[0]).await, "the replacement serves");
}

/// VTI-KEY-182, #3275 review N3/L4: a compromise revocation is never refused
/// by the timing guard of a routine abort — not a staged successor within
/// `ABORT_BEFORE_SWITCH_SECS` of its switch, and not one in its overlap with
/// no other key in use. Its rotation is aborted and the role replaced.
#[tokio::test]
async fn a_compromise_revocation_is_never_refused_by_the_late_abort_guard() {
    use crate::operations::dids::role_keys::ABORT_BEFORE_SWITCH_SECS;
    for past_switch in [false, true] {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let (did, _) = h.create(&sa).await;
        let (old, new, rotation_id, switch) = rotated(&h, &sa, &did).await;
        let now = affinidi_time::unix_seconds(crate::clock::now());
        let to = if past_switch {
            switch - now + 10
        } else {
            switch - now - ABORT_BEFORE_SWITCH_SECS / 2
        };
        h.advance(&rotation_id, to).await;
        let (preview, applied) = revoke(
            &h,
            &sa,
            json!({ "did": did, "role": "operational", "verificationMethod": new, "compromisedSince": SINCE }),
        )
        .await;
        // A revoked successor's predecessor never counts: whether it is
        // given back turns on when the apply marks, which the preview cannot
        // know, so a replacement is minted either way (#3279 re-review, R1).
        assert_eq!(
            ops(&preview["preview"]),
            ["revokeKey", "addKey", "rotateUpdateKey", "commitUpdateKey"],
            "past_switch={past_switch}"
        );
        assert_eq!(applied["rotation"]["state"], "aborted", "{past_switch}");
        assert!(!has_schedule(&h, &new).await, "{past_switch}");
        assert!(!in_force(&h, &new).await, "{past_switch}");
        let doc = h.head(&did).await.document;
        assert_eq!(method(&doc, &new).unwrap()["revoked"], SINCE);
        // Before the switch the predecessor was never left: given back.
        assert_eq!(in_force(&h, &old).await, !past_switch, "{past_switch}");
        assert!(
            role_ids(&doc, "operational")
                .iter()
                .any(|id| id != &old && id != &new),
            "{past_switch}: the replacement is published"
        );
    }
}

/// #3279 re-review, R1 (CONVENTIONS §9.3, VTI-KEY-182): a revocation of a
/// staged successor previewed before the switch and approved after it never
/// leaves the role empty. The preview cannot know the predecessor will be
/// out of use by then, so it never counts it, and the replacement it planned
/// is in force after the apply.
#[tokio::test]
async fn a_successor_revocation_approved_past_the_switch_leaves_a_key_in_force() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (old, new, rotation_id, switch) = rotated(&h, &sa, &did).await;
    let (apply, _) = approved(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": new, "compromisedSince": SINCE }),
    )
    .await;
    let now = affinidi_time::unix_seconds(crate::clock::now());
    h.advance(&rotation_id, switch - now + 10).await;
    let b = call_revoke(&h, &sa, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    assert!(!in_force(&h, &new).await);
    assert!(
        !in_force(&h, &old).await,
        "past the switch the predecessor is out of use"
    );
    let doc = h.head(&did).await.document;
    let mut serving = 0;
    for id in role_ids(&doc, "operational") {
        if id != old && id != new && in_force(&h, &id).await {
            serving += 1;
        }
    }
    assert_eq!(serving, 1, "the replacement serves the role: {doc}");
}

/// #3279 re-review, R7 (*Conformance* item 1): a mark is never overwritten,
/// nor lifted, by a plan that does not own it. Two plans retiring the same
/// key each hold it; lifting one's claim — its entry never committed — keeps
/// the key out of force under the other's, and only the last claim lifted
/// brings it back.
#[tokio::test]
async fn one_plans_lifted_mark_never_lifts_another_plans() {
    use crate::operations::dids::role_keys::{
        clear_pending_retirements, mark_pending_retirements, pending_retirements,
    };
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let pk = record(&h, &added).await.public_key;
    let log_did = h.head(&did).await.record.did;
    let first = claimed_removal(&h, &log_did, "retireKey", &[(added.clone(), pk.clone())]).await;
    mark_pending_retirements(&h.state.keys_ks, first.plan(), &log_did, false)
        .await
        .unwrap();
    let second = claimed_removal(&h, &log_did, "retireKey", &[(added.clone(), pk)]).await;
    mark_pending_retirements(&h.state.keys_ks, second.plan(), &log_did, false)
        .await
        .unwrap();
    let mark = pending_retirements(&h.state.keys_ks)
        .await
        .unwrap()
        .into_iter()
        .find(|(id, _)| id == &added)
        .and_then(|(_, m)| m)
        .expect("marked");
    assert!(mark.owned_by(&first.plan().preview_id), "{mark:?}");
    assert!(mark.owned_by(&second.plan().preview_id), "{mark:?}");
    clear_pending_retirements(&h.state.keys_ks, &first.plan().preview_id)
        .await
        .unwrap();
    assert!(
        !in_force(&h, &added).await,
        "the other plan still holds it out of force"
    );
    clear_pending_retirements(&h.state.keys_ks, &second.plan().preview_id)
        .await
        .unwrap();
    assert!(in_force(&h, &added).await, "no plan holds it any more");
}

/// #3279 re-review, R6 (VTI-KEY-182): a revocation previewed as a dry run, or
/// one its approver declined, never blocks a routine preview of its caller —
/// only one whose step-up was asked for does
/// (`a_routine_preview_never_cancels_a_pending_revocation`).
#[tokio::test]
async fn a_dry_run_or_declined_revocation_never_blocks_a_routine_preview() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let payload = json!({ "did": did, "role": "operational", "verificationMethod": added, "compromisedSince": SINCE });
    let b = dry(&h, &sa, payload.clone()).await;
    assert!(
        b.to_string().contains("previewId"),
        "a dry run's plan is held: {b}"
    );
    let routine = h
        .call(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    assert!(
        routine.to_string().contains("previewId")
            && !routine.to_string().contains("awaits its step-up"),
        "a dry run blocks nothing: {routine}"
    );
    // Asked for, then declined.
    let b = call_revoke(&h, &sa, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = call_revoke(&h, &sa, apply).await;
    let hint = held["payload"]["expects"][0]["hint"].clone();
    crate::trust_tasks::step_up::handle_approve_response(
        &h.state,
        &sa.auth,
        answer_doc(
            &sa.sk,
            json!({
                "subject": sa.auth.did,
                "challenge": hint["challenge"],
                "decision": "denied",
                "deniedReason": "not now",
            }),
        ),
    )
    .await;
    let routine = h
        .call(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    assert!(
        routine.to_string().contains("previewId")
            && !routine.to_string().contains("awaits its step-up"),
        "a declined revocation blocks nothing: {routine}"
    );
}

/// VTI-KEY-182, CONVENTIONS §6.4: a rotation being applied — approved and
/// claimed — never blocks a revocation, which sets it aside: resending it is
/// `previewStale`. (A pending preview of the same caller is superseded at the
/// revocation's preview; another caller's goes stale when the head moves.)
#[tokio::test]
async fn vti_key_182_a_pending_rotation_never_blocks_a_revocation() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    // Awaiting approval.
    let payload = json!({ "did": did, "role": "operational" });
    let b = h.call(&sa, ROTATE, payload.clone()).await;
    let mut pending = payload;
    pending["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = h.call(&sa, ROTATE, pending.clone()).await;
    // Approved and claimed: being applied.
    h.approve(&sa, &held).await;
    let digest = vta_key_roles::plan::request_digest(ROTATE, &pending).unwrap();
    let base = h.head(&did).await.version_id;
    let preview_id = pending["previewId"].as_str().unwrap().to_string();
    h.plans()
        .claim(
            &preview_id,
            &vta_key_roles::plan::ApplyRequest {
                type_uri: ROTATE,
                caller: &sa.auth.did,
                request_digest: &digest,
                current_version_id: Some(&base),
            },
            affinidi_time::unix_seconds(crate::clock::now()),
        )
        .await
        .unwrap();
    let (_, applied) = revoke(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": added, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(applied["outcome"], "applied");
    assert!(h.plans().get(&preview_id).await.unwrap().is_none());
    assert_eq!(h.plans().quarantined().await.unwrap().len(), 1, "set aside");
    let b = h.call(&sa, ROTATE, pending).await;
    assert_eq!(code(&b), "vta/dids:previewStale", "{b}");
}

/// CONVENTIONS §9.4 `scope: key`: the update authority moves to its
/// committed routine successor and a fresh one is committed; the exposed
/// routine key's record is revoked.
#[tokio::test]
async fn conventions_9_4_scope_key_moves_the_update_authority() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let head = h.head(&did).await;
    let exposed = head.active_update_keys.clone();
    let committed = append::committed_update_key(&h.state.keys_ks, &head)
        .await
        .unwrap();
    // The exposed routine keys' records, active before the revocation.
    let mut exposed_before = Vec::new();
    for (_, r) in
        crate::operations::dids::role_keys::bindings_for(&h.state.keys_ks, &head.record.did)
            .await
            .unwrap()
    {
        let r = r.unwrap();
        if exposed.contains(&r.public_key) {
            assert_eq!(r.status, vta_sdk::keys::KeyStatus::Active, "{}", r.key_id);
            exposed_before.push(r.key_id);
        }
    }
    assert!(
        !exposed_before.is_empty(),
        "the exposed update key has a record"
    );
    let (preview, applied) = revoke(
        &h,
        &sa,
        json!({ "did": did, "role": "update", "scope": "key", "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(
        ops(&preview["preview"]),
        ["revokeKey", "rotateUpdateKey", "commitUpdateKey"]
    );
    assert_eq!(
        preview["preview"]["changes"][1]["publicKeyMultibase"],
        committed.public_key.as_str()
    );
    let after = h.head(&did).await;
    assert_eq!(after.active_update_keys, vec![committed.public_key.clone()]);
    assert_eq!(after.document, head.document, "the document is unchanged");
    assert_eq!(applied["keys"][0]["state"], "revoked");
    let mut matched = 0;
    for (_, r) in
        crate::operations::dids::role_keys::bindings_for(&h.state.keys_ks, &after.record.did)
            .await
            .unwrap()
    {
        let r = r.unwrap();
        if exposed.contains(&r.public_key) {
            matched += 1;
            assert!(
                exposed_before.iter().any(|k| k == &r.key_id),
                "{} was active before",
                r.key_id
            );
            assert_eq!(r.status, vta_sdk::keys::KeyStatus::Revoked, "{}", r.key_id);
        }
    }
    assert!(
        matched >= 1,
        "at least one exposed record was found and revoked"
    );
}

/// CONVENTIONS §9.4: `scope: key` with no sound committed successor is
/// `noSoundSuccessor`; `scope: boundary` below level 3 is
/// `assuranceLevelMismatch`, naming the deactivate-and-replace instruction.
#[tokio::test]
async fn conventions_9_4_no_sound_successor_and_boundary_below_level_3() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let b = dry(
        &h,
        &sa,
        json!({
            "did": did, "role": "update", "scope": "boundary", "compromisedSince": SINCE,
            "recoveryCommitment": recovery_commitment(),
        }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids:assuranceLevelMismatch", "{b}");
    assert!(b.to_string().contains("deactivate"), "{b}");

    let head = h.head(&did).await;
    let committed = append::committed_update_key(&h.state.keys_ks, &head)
        .await
        .unwrap();
    let mut r = committed.clone();
    r.status = vta_sdk::keys::KeyStatus::Revoked;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&committed.key_id), &r)
        .await
        .unwrap();
    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "role": "update", "scope": "key", "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids/keys/revoke:noSoundSuccessor", "{b}");
}

/// CONVENTIONS §9.2, *Conformance* item 2: a compromise time later than the
/// request's `issuedAt` is refused; members a role does not take are
/// `notApplicableToRole`; `update` is a super-admin's, the other roles a
/// context admin's too (revocation is easier to reach than addition, §6.5).
#[tokio::test]
async fn requests_out_of_place_are_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let op = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    let att = role_ids(&h.head(&did).await.document, "attestation")[0].clone();
    let later = crate::clock::rfc3339_secs(crate::clock::now() + crate::clock::days(1));
    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": op, "compromisedSince": later }),
    )
    .await;
    assert_eq!(
        code(&b),
        "vta/dids/keys/revoke:compromiseTimeInFuture",
        "{b}"
    );
    for payload in [
        json!({ "did": did, "role": "update", "scope": "key", "verificationMethod": op, "compromisedSince": SINCE }),
        json!({ "did": did, "role": "update", "scope": "key", "replacement": {}, "compromisedSince": SINCE }),
        json!({ "did": did, "role": "operational", "verificationMethod": op, "scope": "key", "compromisedSince": SINCE }),
    ] {
        let b = dry(&h, &sa, payload).await;
        assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{b}");
    }
    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": att, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids:keyNotFound", "wrong role: {b}");

    let admin = Caller::context_admin();
    let b = dry(
        &h,
        &admin,
        json!({ "did": did, "role": "attestation", "verificationMethod": att, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(b["payload"]["outcome"], "preview", "a context admin's: {b}");
    let warnings = b["payload"]["preview"]["warnings"].to_string();
    assert!(warnings.contains("attestationReissuanceRequired"), "{b}");
    let b = dry(
        &h,
        &admin,
        json!({ "did": did, "role": "update", "scope": "key", "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
}

/// The VTA signs as itself with the first key of each role and does not
/// follow a change to its own keys, so its own identity is refused, alerted
/// and audited, as `keys/rotate` and `keys/retire` refuse it.
#[tokio::test]
async fn the_vtas_own_identity_is_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let op = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    h.state.config.write().await.vta_did = Some(did.clone());
    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": op, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("own identity"), "{b}");
    assert!(h.audit_text().await.contains("reason=ownIdentity"));
}

/// VTI-KEY-123 for a collected identifier: its messaging session is keyed on
/// the keys in force, so a session opened before the revocation is stale at
/// it and rebuilt without the revoked key.
#[tokio::test]
async fn vti_key_123_a_collection_session_drops_the_revoked_key() {
    use crate::operations::collection::{Candidate, collection_secrets};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let first = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    added_operational(&h, &sa, &did).await;
    let candidate = |head: &append::IdentityHead| Candidate {
        context_id: CONTEXT.into(),
        identifier: did.clone(),
        log_did: head.record.did.clone(),
        mediator_did: "did:web:mediator.example".into(),
        document: head.document.clone(),
    };
    let cand = candidate(&h.head(&did).await);
    let now = affinidi_time::unix_seconds(crate::clock::now());
    let before = cand.session_fingerprint(&h.state.keys_ks, now).await;
    let (_, signing) = collection_secrets(&h.state, &cand).await.unwrap();
    assert_eq!(signing.as_deref(), Some(first.as_str()));
    revoke(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": first, "compromisedSince": SINCE }),
    )
    .await;
    // The session opened before is stale, even against the old document.
    assert_ne!(
        cand.session_fingerprint(&h.state.keys_ks, now).await,
        before
    );
    let cand = candidate(&h.head(&did).await);
    let (secrets, signing) = collection_secrets(&h.state, &cand).await.unwrap();
    assert_ne!(signing.as_deref(), Some(first.as_str()));
    assert!(!secrets.iter().any(|s| s.id == first), "never loaded");
}

/// Preview and hold `payload`, and approve its step-up: the apply request,
/// ready to send, and the held answer.
async fn approved(h: &H, caller: &Caller, payload: Value) -> (Value, Value) {
    let b = call_revoke(h, caller, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = call_revoke(h, caller, apply.clone()).await;
    h.approve(caller, &held).await;
    (apply, held)
}

/// What `keys/import` left before this build refused it: an active, unbound
/// record of `own`'s material, `key_id`, in the context `elsewhere`.
async fn plant_imported_copy(
    h: &H,
    own: &vta_sdk::keys::KeyRecord,
    key_id: &str,
) -> vta_sdk::keys::KeyRecord {
    let mut planted = own.clone();
    planted.key_id = key_id.into();
    planted.origin = vta_sdk::keys::KeyOrigin::Imported;
    planted.context_id = Some("elsewhere".into());
    planted.derivation_path = String::new();
    planted.status = vta_sdk::keys::KeyStatus::Active;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&planted.key_id), &planted)
        .await
        .unwrap();
    planted
}

/// #3279 review, M1 (VTI-KEY-182, VTI-KEY-125, *Conformance* items 1 and 6):
/// whoever holds the compromised key cannot veto its revocation by importing
/// it elsewhere. A record of the material in another context — an import the
/// attacker made — is revoked with the change, alerted and audited naming its
/// context; both records end `Revoked`. A routine retirement is still refused
/// by such a record (`a_change_never_retires_a_key_that_is_not_the_identitys_own`).
#[tokio::test]
async fn vti_key_182_another_record_of_the_material_never_vetoes_its_revocation() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let stolen = added_operational(&h, &sa, &did).await;
    let own = record(&h, &stolen).await;
    // What `keys/import` left before this build refused it: an active,
    // unbound record of the material in another context.
    let planted = plant_imported_copy(&h, &own, "imported-by-the-thief").await;
    // And its X25519 conversion: the same secret, found though the change
    // never names it (#3279 re-review, R4).
    let ed = crate::operations::key_custody::materials_of(&own.public_key, Some(&own.key_type));
    let x = ed
        .iter()
        .find(|m| m[..2] == [0xec, 0x01])
        .expect("an Ed25519 key has an X25519 conversion")
        .clone();
    let mut converted = planted.clone();
    converted.key_id = "converted-by-the-thief".into();
    converted.key_type = vta_sdk::keys::KeyType::X25519;
    converted.public_key = multibase::encode(multibase::Base::Base58Btc, &x);
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&converted.key_id), &converted)
        .await
        .unwrap();
    let (_, applied) = revoke(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": stolen, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(applied["outcome"], "applied");
    for id in [
        stolen.as_str(),
        "imported-by-the-thief",
        "converted-by-the-thief",
    ] {
        assert_eq!(
            record(&h, id).await.status,
            vta_sdk::keys::KeyStatus::Revoked,
            "{id}"
        );
        assert!(!in_force(&h, id).await, "{id}");
    }
    let audit = h.audit_text().await;
    assert!(
        audit.contains("foreignRecord=imported-by-the-thief"),
        "{audit}"
    );
    assert!(audit.contains("context=elsewhere"), "{audit}");
    assert!(
        audit.contains("foreignRecord=converted-by-the-thief"),
        "{audit}"
    );
    assert!(
        audit.contains("alsoRevokes=imported-by-the-thief@elsewhere"),
        "{audit}"
    );
}

/// #3279 review, M1 (VTI-KEY-071): `keys/import` of the material of a
/// key-role identity's active role key is refused and audited — the import
/// that would have vetoed a revocation, closed at the door.
#[tokio::test]
async fn importing_a_role_keys_material_is_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let secret = [0x3cu8; 32];
    let first = import(&h, vta_keys::KeyType::Ed25519, &secret, "imported-first")
        .await
        .expect("imported");
    // Bind it to the identity's role, as if the VTA had minted it there.
    let (mut binding, _) = crate::operations::dids::role_keys::bindings_for(
        &h.state.keys_ks,
        &h.head(&did).await.record.did,
    )
    .await
    .unwrap()
    .into_iter()
    .next()
    .unwrap();
    binding.key_id = first.clone();
    h.state
        .keys_ks
        .insert(
            format!(
                "{}{first}",
                crate::operations::dids::role_keys::BINDING_PREFIX
            ),
            &binding,
        )
        .await
        .unwrap();
    let again = import(&h, vta_keys::KeyType::Ed25519, &secret, "imported-again").await;
    assert!(
        matches!(&again, Err(vti_common::error::AppError::Conflict(m)) if m.contains("VTI-KEY-071")),
        "{again:?}"
    );
    assert!(h.audit_text().await.contains("VTI-KEY-071"));
    // The X25519 key converted from it is the same secret (#3279 re-review,
    // R4).
    let x = affinidi_crypto::ed25519::ed25519_private_to_x25519(&secret);
    let converted = import(&h, vta_keys::KeyType::X25519, &x, "imported-converted").await;
    assert!(
        matches!(&converted, Err(vti_common::error::AppError::Conflict(m)) if m.contains("VTI-KEY-071")),
        "{converted:?}"
    );
    import(
        &h,
        vta_keys::KeyType::Ed25519,
        &[0x4du8; 32],
        "imported-other",
    )
    .await
    .expect("material no role key holds still imports");
}

/// #3279 review, S1, L8 (*Consent/purpose*, CONVENTIONS §6.2): the step-up
/// words state the compromise time — the one the document publishes, or for
/// an `update` key the request's, floored to seconds — and the re-issue
/// obligation, within `approve-request`'s 500 characters even for a DID near
/// the 1000-byte limit.
#[tokio::test]
async fn the_step_up_words_state_the_compromise_time_within_500_characters() {
    use crate::trust_tasks::dids_keys_revoke::step_up_reason;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let att = role_ids(&h.head(&did).await.document, "attestation")[0].clone();
    let payload = json!({
        "did": did, "role": "attestation", "verificationMethod": att,
        "compromisedSince": SINCE, "replacement": {},
    });
    let b = call_revoke(&h, &sa, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = call_revoke(&h, &sa, apply.clone()).await;
    let reason = held["payload"]["expects"][0]["hint"]["reason"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(reason.contains(SINCE), "{reason}");
    assert!(reason.contains("Re-sign every status list"), "{reason}");
    assert!(!reason.contains("the stated time"), "{reason}");

    let plan = h
        .plans()
        .get(apply["previewId"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    // An `update` key's time comes from the request, floored to seconds.
    let mut update = plan.clone();
    update.preview["changes"] = json!([{ "op": "revokeKey", "role": "update" }]);
    let words = step_up_reason(&update, &did, Some("2026-01-01T00:00:00.75+02:00"));
    assert!(words.contains("2025-12-31T22:00:00Z"), "{words}");

    // Near the DID limit, with fractional seconds: fitted, nothing dropped
    // that the approver must see.
    let long_did = format!("did:webvh:{}:example.com", "Q".repeat(960));
    let mut long = plan.clone();
    long.preview["changes"][0]["verificationMethod"] = json!(format!("{long_did}#key-9"));
    long.preview["document"] = json!({});
    for requested in ["2026-01-01T00:00:00.123456789Z", SINCE] {
        let words = step_up_reason(&long, &long_did, Some(requested));
        assert!(
            words.chars().count() <= 500,
            "{} chars: {words}",
            words.chars().count()
        );
        assert!(words.contains("2026-01-01T00:00:00Z"), "{words}");
        assert!(words.contains("Re-sign every status list"), "{words}");
    }
}

/// #3279 review, L2 (VTI-KEY-180): approved after the switch moved past, the
/// apply publishes the plan's change — the staged successor retired as the
/// approver was shown — and its response lists that `retireKey`.
#[tokio::test]
async fn an_apply_past_the_switch_states_the_retirement_its_entry_published() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (old, new, rotation_id, switch) = rotated(&h, &sa, &did).await;
    let (apply, _) = approved(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": old, "compromisedSince": SINCE }),
    )
    .await;
    // The approval came late: the switch has passed.
    let now = affinidi_time::unix_seconds(crate::clock::now());
    h.advance(&rotation_id, switch - now + 5).await;
    let b = call_revoke(&h, &sa, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let keys = b["payload"]["keys"].as_array().unwrap();
    assert!(
        keys.iter()
            .any(|k| k["state"] == "retired" && k["verificationMethod"] == new.as_str()),
        "{b}"
    );
    assert_eq!(b["payload"]["rotation"]["state"], "aborted", "{b}");
    assert!(method(&h.head(&did).await.document, &new).is_none());
}

/// #3279 review, L5 (VTI-KEY-182): a routine preview never cancels a
/// revocation awaiting its step-up; the revocation, approved, still applies.
#[tokio::test]
async fn a_routine_preview_never_cancels_a_pending_revocation() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let payload = json!({ "did": did, "role": "operational", "verificationMethod": added, "compromisedSince": SINCE });
    let b = call_revoke(&h, &sa, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = call_revoke(&h, &sa, apply.clone()).await;
    let routine = h
        .call(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    assert!(
        routine.to_string().contains("awaits its step-up"),
        "{routine}"
    );
    h.approve(&sa, &held).await;
    let b = call_revoke(&h, &sa, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
}

/// #3279 review, L6 (CONVENTIONS §9.4): a recovery member beside `scope: key`
/// is refused, never dropped — at level 2, `assuranceLevelMismatch`.
#[tokio::test]
async fn a_recovery_member_beside_scope_key_is_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let b = dry(
        &h,
        &sa,
        json!({
            "did": did, "role": "update", "scope": "key", "compromisedSince": SINCE,
            "recoveryCommitment": recovery_commitment(),
        }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids:assuranceLevelMismatch", "{b}");
}

/// #3279 review, L1 (*Conformance* item 1): an approved revocation that
/// stopped between its marks and holding its entry keeps its keys out of
/// force when the reconciler hands the plan back — a routine change's marks
/// are lifted (`a_released_or_reaped_plan_lifts_its_pending_retirements`).
#[tokio::test]
async fn a_released_compromise_revocation_keeps_its_keys_out_of_force() {
    use crate::operations::dids::role_keys::{mark_pending_retirements, pending_retirements};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let pk = record(&h, &added).await.public_key;
    let log_did = h.head(&did).await.record.did;
    let claimed =
        claimed_removal_as(&h, REVOKE, &log_did, "revokeKey", &[(added.clone(), pk)]).await;
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &log_did, true)
        .await
        .unwrap();
    let preview_id = claimed.plan().preview_id.clone();
    drop(claimed);
    let config = h.state.config.read().await.clone();
    let deps = append::AppendDeps::from_app_state(
        &h.state,
        &config,
        h.state.did_resolver.as_ref().unwrap(),
    );
    let later = || affinidi_time::unix_seconds(crate::clock::now()) + 86_400;
    let r =
        crate::operations::did_webvh::key_role_reconcile::reconcile_one(&deps, &preview_id, &later)
            .await
            .unwrap();
    assert!(
        matches!(
            r,
            Some(crate::operations::did_webvh::key_role_reconcile::Reconciled::Released)
        ),
        "{r:?}"
    );
    assert!(
        pending_retirements(&h.state.keys_ks)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| id == &added),
        "the mark is kept"
    );
    assert!(!in_force(&h, &added).await);
}

/// The 1.2 *Authorization* section, #3271 review: the caller's authority is
/// judged before anything about the key is read — a non-admin naming a key
/// that does not exist is `permissionDenied`, not `keyNotFound` — and an
/// admin of another context does not learn the identity exists (`notFound`).
#[tokio::test]
async fn authority_is_judged_before_the_key_is_looked_up() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let missing = format!("{did}#no-such-key");
    let payload = json!({ "did": did, "role": "operational", "verificationMethod": missing, "compromisedSince": SINCE });
    let mut reader = Caller::context_admin();
    reader.auth = auth_as(&reader.auth.did, Role::Reader, &[CONTEXT]);
    let b = dry(&h, &reader, payload.clone()).await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
    let mut other = Caller::context_admin();
    other.auth = auth_as(&other.auth.did, Role::Admin, &["another-context"]);
    let b = dry(&h, &other, payload.clone()).await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");
    let b = dry(&h, &sa, payload).await;
    assert_eq!(code(&b), "vta/dids:keyNotFound", "{b}");
}

/// No key material in a revocation's preview, plan, response or audit row:
/// the replacement's private half, in every encoding it could leak in.
#[tokio::test]
async fn no_key_material_in_a_revocations_preview_plan_response_or_audit() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let only = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    let payload = json!({ "did": did, "role": "operational", "verificationMethod": only, "compromisedSince": SINCE });
    let b = call_revoke(&h, &sa, payload.clone()).await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let plan_text = String::from_utf8_lossy(
        &h.state
            .dids_plans_ks
            .get_raw(format!("plan:{preview_id}"))
            .await
            .unwrap()
            .unwrap(),
    )
    .into_owned();
    let (preview, applied) = revoke(&h, &sa, payload).await;
    let replacement = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    let mut secrets = Vec::new();
    for id in [only.as_str(), replacement.as_str()] {
        let mut r = record(&h, id).await;
        r.status = vta_sdk::keys::KeyStatus::Active; // read the revoked one too
        let key = crate::operations::key_custody::derive_record_key(
            &h.state.contexts_ks,
            &h.state.keys_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            "test",
            &r,
            "test",
        )
        .await;
        if let Ok(key) = key {
            secrets.push(*key.ed25519_signing_key_bytes().unwrap());
        }
    }
    assert!(!secrets.is_empty(), "the replacement's secret is read");
    let audit = h.audit_text().await;
    for secret in &secrets {
        let encodings = [
            hex::encode(secret),
            multibase::encode(Base::Base58Btc, secret)[1..].to_string(),
            {
                use base64::Engine;
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret)
            },
            {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode(secret)
            },
        ];
        for (what, text) in [
            ("held", b.to_string()),
            ("preview", preview.to_string()),
            ("applied", applied.to_string()),
            ("plan", plan_text.clone()),
            ("audit", audit.clone()),
        ] {
            for e in &encodings {
                assert!(!text.contains(e.as_str()), "{what} leaks a key");
            }
            assert!(!text.contains("privateKey"), "{what}");
        }
    }
}

/// R2.1: a revocation whose host did not confirm its entry is resumed by the
/// same request once its lease has passed, and answered from the plan's own
/// change (`target_of_plan`): the key was out of force throughout.
#[tokio::test]
async fn an_unconfirmed_revocation_is_resumed_from_its_plan() {
    let mut h = H::new().await;
    let host = super::retire::hosted(&mut h).await;
    let sa = Caller::super_admin();
    let did = super::retire::create_hosted(&h, &sa).await;
    let only = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    let (apply, _) = approved(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": only, "compromisedSince": SINCE }),
    )
    .await;
    host.fail_next_publishes(1);
    let b = call_revoke(&h, &sa, apply.clone()).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    let plan = h
        .plans()
        .get(apply["previewId"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(plan.holds_signed_entry());
    assert!(
        !in_force(&h, &only).await,
        "out of force before the publish"
    );
    super::retire::lapse_lease(&h, &apply).await;
    let b = call_revoke(&h, &sa, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let keys = b["payload"]["keys"].as_array().unwrap();
    assert!(
        keys.iter()
            .any(|k| k["state"] == "revoked" && k["verificationMethod"] == only.as_str()),
        "{b}"
    );
    assert!(
        keys.iter().any(|k| k["state"] == "active"),
        "the replacement: {b}"
    );
    assert_eq!(
        record(&h, &only).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
}

/// VTI-KEY-123 for `messaging`: a revoked messaging key decrypts nothing and
/// is used for nothing at any door.
#[tokio::test]
async fn a_revoked_messaging_key_decrypts_nothing() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let msg = role_ids(&h.head(&did).await.document, "messaging")[0].clone();
    assert!(h.may(&msg, KeyUse::IdentityMessaging { did: &did }).await);
    let (_, applied) = revoke(
        &h,
        &sa,
        json!({ "did": did, "role": "messaging", "verificationMethod": msg, "compromisedSince": SINCE }),
    )
    .await;
    assert_eq!(applied["keys"][0]["state"], "revoked");
    assert!(!h.may(&msg, KeyUse::IdentityMessaging { did: &did }).await);
    every_door_refuses(&h, &sa, &did, &msg).await;
}

/// An attestation revocation applied (not a dry run): revoked with its
/// compromise time, the re-issue warning previewed, a replacement on request,
/// and the key used for nothing — no artefact is signed with it again.
#[tokio::test]
async fn an_attestation_revocation_applies() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let att = role_ids(&h.head(&did).await.document, "attestation")[0].clone();
    let (preview, applied) = revoke(
        &h,
        &sa,
        json!({
            "did": did, "role": "attestation", "verificationMethod": att,
            "compromisedSince": SINCE, "replacement": {},
        }),
    )
    .await;
    assert!(
        preview["preview"]["warnings"]
            .to_string()
            .contains("attestationReissuanceRequired")
    );
    assert_eq!(applied["outcome"], "applied");
    let doc = h.head(&did).await.document;
    assert_eq!(method(&doc, &att).unwrap()["revoked"], SINCE);
    let ids = role_ids(&doc, "attestation");
    assert!(!ids.contains(&att) && !ids.is_empty(), "replaced");
    assert!(!h.may(&att, KeyUse::AttestationArtefact { did: &did }).await);
    every_door_refuses(&h, &sa, &did, &att).await;
}

/// 1.1 speaks `vta/dids/_shared/0.2`, whose `KeyType` cannot name `mldsa87`:
/// an mldsa87 replacement is refused by its schema (`malformedRequest`), and
/// an mldsa87 key it cannot name is refused revoking, naming 1.2 — which
/// revokes it.
#[tokio::test]
async fn revoke_1_1_cannot_name_mldsa87() {
    #[allow(deprecated)]
    const REVOKE_1_1: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_1;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let call_1_1 = |payload: Value| async {
        body(
            &crate::trust_tasks::dids_keys_revoke::handle_keys_revoke(
                &h.state,
                &sa.auth,
                doc_with(&sa.auth.did, REVOKE_1_1, payload),
            )
            .await,
        )
    };
    let att = role_ids(&h.head(&did).await.document, "attestation")[0].clone();
    let b = call_1_1(json!({
        "did": did, "role": "attestation", "verificationMethod": att,
        "compromisedSince": SINCE, "replacement": { "keyType": "mldsa87" },
        "dryRun": true,
    }))
    .await;
    assert_eq!(code(&b), "malformedRequest", "{b}");
    assert!(b.to_string().contains("mldsa87"), "{b}");

    let added = h
        .add(
            &sa,
            json!({ "did": did, "role": "attestation", "keyType": "mldsa87" }),
        )
        .await;
    let pq = added["keys"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string();
    let payload = json!({
        "did": did, "role": "attestation", "verificationMethod": pq,
        "compromisedSince": SINCE, "dryRun": true,
    });
    let b = call_1_1(payload.clone()).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("vta/dids/keys/revoke/1.2"), "{b}");
    let b = dry(&h, &sa, payload).await;
    assert_eq!(b["payload"]["outcome"], "preview", "1.2 revokes it: {b}");
}

/// #3279 third review, S1 (*Conformance* item 1): the break-glass offline
/// lift checks every plan holding a mark, not only the first. A mark whose
/// first claim (P1) is an orphan, joined by a live revocation (P2), is
/// refused; once P2 is gone too, the whole orphaned mark is lifted — and
/// only while it is as read.
#[tokio::test]
async fn the_offline_lift_refuses_while_any_plan_holding_the_mark_exists() {
    use crate::operations::dids::role_keys::{
        OfflineLiftRefusal, lift_orphaned_mark, mark_pending_retirements, orphaned_mark,
    };
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let pk = record(&h, &added).await.public_key;
    let log_did = h.head(&did).await.record.did;
    let p1 = claimed_removal(&h, &log_did, "retireKey", &[(added.clone(), pk.clone())]).await;
    mark_pending_retirements(&h.state.keys_ks, p1.plan(), &log_did, false)
        .await
        .unwrap();
    let p2 = claimed_removal_as(&h, REVOKE, &log_did, "revokeKey", &[(added.clone(), pk)]).await;
    mark_pending_retirements(&h.state.keys_ks, p2.plan(), &log_did, true)
        .await
        .unwrap();
    let gone = |id: String| {
        let ks = h.state.dids_plans_ks.clone();
        async move { ks.remove(format!("plan:{id}")).await.unwrap() }
    };
    gone(p1.plan().preview_id.clone()).await;
    let plans = h.plans();
    let r = orphaned_mark(&h.state.keys_ks, &plans, &added)
        .await
        .unwrap();
    assert!(
        matches!(&r, Err(OfflineLiftRefusal::PlanExists(id)) if *id == p2.plan().preview_id),
        "{r:?}"
    );
    assert!(!in_force(&h, &added).await);
    gone(p2.plan().preview_id.clone()).await;
    let orphan = orphaned_mark(&h.state.keys_ks, &plans, &added)
        .await
        .unwrap()
        .expect("every claim is an orphan");
    assert_eq!(orphan.mark.as_ref().unwrap().owners().len(), 2);
    assert!(
        lift_orphaned_mark(&h.state.keys_ks, &added, &orphan)
            .await
            .unwrap()
    );
    assert!(
        !lift_orphaned_mark(&h.state.keys_ks, &added, &orphan)
            .await
            .unwrap(),
        "compare-and-set: the row changed"
    );
}

/// The `raised:` marker the raise door writes once the level-1 update key is
/// admitted for `preview_id` (`require_raise_key_use`): the raise signed.
async fn spend_admission(h: &H, did: &str, preview_id: &str) {
    use crate::operations::key_custody::{RaiseMarker, raise_marker};
    h.state
        .dids_plans_ks
        .insert(
            raise_marker(did, "z6MkTestLevelOneKey"),
            &RaiseMarker {
                base_version_id: "1-test".into(),
                preview_id: preview_id.to_string(),
                at: affinidi_time::unix_seconds(crate::clock::now()),
            },
        )
        .await
        .unwrap();
}

/// One pass of the plan sweep at `now`.
async fn sweep_at(h: &H, now: i64) -> crate::operations::dids::plans::SweepReport {
    crate::operations::dids::plans::sweep(
        &h.state.dids_plans_ks,
        &h.state.keys_ks,
        &h.state.audit_sink,
        now,
    )
    .await
    .unwrap()
}

/// #3279 third review, L1 (*Conformance* item 1): an upgrade's
/// `previousKeys: revoke` that stops between its marks and holding its entry
/// keeps its keys out of force, as `vta/dids/keys/revoke` does: `settle`
/// keys on the change (`revokeKey`), not the task. Its `raised:` marker says
/// the level-1 key's one admission is spent, so it is set aside rather than
/// handed back to a request that could only be refused (#3279 final review,
/// #3241; #3283 review, L1). And the sweep that reaps the set-aside plan
/// leaves its marks (#3283 review, S1): the key is still out of force after
/// it, and the orphan resolver keeps the mark while the identity lists it.
#[tokio::test]
async fn a_released_upgrade_revocation_keeps_its_keys_out_of_force() {
    use crate::operations::dids::role_keys::{mark_pending_retirements, pending_retirements};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let pk = record(&h, &added).await.public_key;
    let log_did = h.head(&did).await.record.did;
    let claimed = claimed_removal(&h, &log_did, "revokeKey", &[(added.clone(), pk)]).await;
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &log_did, true)
        .await
        .unwrap();
    let preview_id = claimed.plan().preview_id.clone();
    drop(claimed);
    spend_admission(&h, &log_did, &preview_id).await;
    let config = h.state.config.read().await.clone();
    let deps = append::AppendDeps::from_app_state(
        &h.state,
        &config,
        h.state.did_resolver.as_ref().unwrap(),
    );
    let later = || affinidi_time::unix_seconds(crate::clock::now()) + 86_400;
    let r =
        crate::operations::did_webvh::key_role_reconcile::reconcile_one(&deps, &preview_id, &later)
            .await
            .unwrap();
    assert!(
        matches!(
            r,
            Some(crate::operations::did_webvh::key_role_reconcile::Reconciled::SetAside)
        ),
        "{r:?}"
    );
    assert!(
        matches!(
            h.plans().get(&preview_id).await.unwrap().unwrap().state,
            vta_key_roles::plan::PlanState::Aborted { .. }
        ),
        "set aside"
    );
    assert!(
        pending_retirements(&h.state.keys_ks)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| id == &added),
        "the mark is kept"
    );
    assert!(!in_force(&h, &added).await);
    // Not orphaned while the set-aside plan stands: the resolver keeps it.
    let orphans =
        crate::operations::did_webvh::key_role_reconcile::resolve_orphaned_marks(&deps, "test")
            .await
            .unwrap();
    assert!(orphans.is_empty(), "{orphans:?}");
    assert!(!in_force(&h, &added).await);

    // The sweep reaps the set-aside plan and leaves its marks (#3283
    // review, S1): the key is still out of force.
    let swept = sweep_at(&h, later()).await;
    assert!(
        swept.reaped.iter().any(|(id, _)| id == &preview_id),
        "{:?}",
        swept.reaped
    );
    assert!(
        h.plans().get(&preview_id).await.unwrap().is_none(),
        "reaped"
    );
    assert!(
        pending_retirements(&h.state.keys_ks)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| id == &added),
        "the mark outlives the plan"
    );
    assert!(!in_force(&h, &added).await, "still out of force");
    // An orphan now, kept while the identity lists the key.
    let orphans =
        crate::operations::did_webvh::key_role_reconcile::resolve_orphaned_marks(&deps, "test")
            .await
            .unwrap();
    assert!(
        orphans.iter().any(|(id, r)| id == &added
            && matches!(
                r,
                crate::operations::did_webvh::key_role_reconcile::MarkResolution::Kept
            )),
        "{orphans:?}"
    );
    assert!(!in_force(&h, &added).await, "still out of force");
}

/// #3283 review, S1: a `vta/dids/keys/revoke` that stopped before holding
/// its entry is handed back with its marks kept (no one-shot admission), and
/// if it then lapses the sweep reaps it without lifting them: the key stays
/// out of force (*Conformance* item 1). The same gap was open since #3279.
#[tokio::test]
async fn a_lapsed_revocation_keeps_its_keys_out_of_force_past_the_sweep() {
    use crate::operations::dids::role_keys::{mark_pending_retirements, pending_retirements};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let pk = record(&h, &added).await.public_key;
    let log_did = h.head(&did).await.record.did;
    let claimed =
        claimed_removal_as(&h, REVOKE, &log_did, "revokeKey", &[(added.clone(), pk)]).await;
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &log_did, true)
        .await
        .unwrap();
    let preview_id = claimed.plan().preview_id.clone();
    drop(claimed);
    let config = h.state.config.read().await.clone();
    let deps = append::AppendDeps::from_app_state(
        &h.state,
        &config,
        h.state.did_resolver.as_ref().unwrap(),
    );
    let later = || affinidi_time::unix_seconds(crate::clock::now()) + 86_400;
    let r =
        crate::operations::did_webvh::key_role_reconcile::reconcile_one(&deps, &preview_id, &later)
            .await
            .unwrap();
    assert!(
        matches!(
            r,
            Some(crate::operations::did_webvh::key_role_reconcile::Reconciled::Released)
        ),
        "{r:?}"
    );
    assert!(!in_force(&h, &added).await, "kept on release");
    // Lapsed: reaped, its marks left.
    let swept = sweep_at(&h, later() + 86_400).await;
    assert!(
        swept
            .reaped
            .iter()
            .any(|(id, lapsed)| id == &preview_id && *lapsed),
        "{:?}",
        swept.reaped
    );
    assert!(
        pending_retirements(&h.state.keys_ks)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| id == &added),
        "the mark outlives the lapsed plan"
    );
    assert!(!in_force(&h, &added).await, "still out of force");
}

/// #3283 review, L1 (#3241): every raise that spent its admission is set
/// aside — the signal is its `raised:` marker, not whether it holds marks — a
/// `previousKeys: retire` raise included, whose marks are lifted (a routine
/// change); and an upgrade that never reached the raise door is handed back.
#[tokio::test]
async fn every_spent_raise_is_set_aside_and_an_unspent_one_released() {
    use crate::operations::did_webvh::key_role_reconcile::{Reconciled, reconcile_one};
    use crate::operations::dids::role_keys::mark_pending_retirements;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let pk = record(&h, &added).await.public_key;
    let log_did = h.head(&did).await.record.did;
    let config = h.state.config.read().await.clone();
    let deps = append::AppendDeps::from_app_state(
        &h.state,
        &config,
        h.state.did_resolver.as_ref().unwrap(),
    );
    let later = || affinidi_time::unix_seconds(crate::clock::now()) + 86_400;

    // Spent, retiring: set aside, its marks lifted.
    let spent = claimed_removal(&h, &log_did, "retireKey", &[(added.clone(), pk.clone())]).await;
    mark_pending_retirements(&h.state.keys_ks, spent.plan(), &log_did, false)
        .await
        .unwrap();
    let spent_id = spent.plan().preview_id.clone();
    drop(spent);
    spend_admission(&h, &log_did, &spent_id).await;
    let r = reconcile_one(&deps, &spent_id, &later).await.unwrap();
    assert!(matches!(r, Some(Reconciled::SetAside)), "{r:?}");
    assert!(
        in_force(&h, &added).await,
        "a routine change's marks are lifted"
    );

    // Unspent, revoking: handed back, its marks kept.
    let unspent = claimed_removal(&h, &log_did, "revokeKey", &[(added.clone(), pk)]).await;
    mark_pending_retirements(&h.state.keys_ks, unspent.plan(), &log_did, true)
        .await
        .unwrap();
    let unspent_id = unspent.plan().preview_id.clone();
    drop(unspent);
    let r = reconcile_one(&deps, &unspent_id, &later).await.unwrap();
    assert!(matches!(r, Some(Reconciled::Released)), "{r:?}");
    assert!(!in_force(&h, &added).await, "a compromise's marks are kept");
}

/// #3283 re-review, L1: the one rule every automatic drop of a plan follows
/// — the sweep's reap and both of the reconciler's supersedes
/// (`role_keys::lift_unless_compromise`): a revocation for compromise's
/// claims are left, a routine change's are lifted.
#[tokio::test]
async fn a_dropped_compromise_plan_keeps_its_marks_and_a_routine_one_lifts_them() {
    use crate::operations::dids::role_keys::{lift_unless_compromise, mark_pending_retirements};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let pk = record(&h, &added).await.public_key;
    let log_did = h.head(&did).await.record.did;

    let revoking = claimed_removal_as(
        &h,
        REVOKE,
        &log_did,
        "revokeKey",
        &[(added.clone(), pk.clone())],
    )
    .await;
    mark_pending_retirements(&h.state.keys_ks, revoking.plan(), &log_did, true)
        .await
        .unwrap();
    assert!(
        !lift_unless_compromise(&h.state.keys_ks, revoking.plan())
            .await
            .unwrap()
    );
    assert!(!in_force(&h, &added).await, "a compromise's marks are kept");
    h.plans().release(revoking).await.unwrap();

    let retiring = claimed_removal(&h, &log_did, "retireKey", &[(added.clone(), pk)]).await;
    mark_pending_retirements(&h.state.keys_ks, retiring.plan(), &log_did, false)
        .await
        .unwrap();
    assert!(
        lift_unless_compromise(&h.state.keys_ks, retiring.plan())
            .await
            .unwrap()
    );
    // Its own claim lifted; the compromise's still holds the key.
    assert!(!in_force(&h, &added).await, "the other claim stands");
}

/// #3283 re-review, L3: whether a raise spent its admission is read from its
/// own identity's `raised:` markers only — another identity's unreadable
/// marker does not set it aside; its own does (fail closed).
#[tokio::test]
async fn only_the_identitys_own_raise_markers_are_read() {
    use crate::operations::key_custody::{RAISE_MARKER_PREFIX, raise_admitted_for};
    let h = H::new().await;
    let ks = &h.state.dids_plans_ks;
    let mine = "did:webvh:Qmmine:example.com".to_string();
    ks.insert_raw(
        format!("{RAISE_MARKER_PREFIX}did:webvh:Qmother:example.com\0z6Mk").into_bytes(),
        b"not a marker".to_vec(),
    )
    .await
    .unwrap();
    assert!(
        !raise_admitted_for(ks, std::slice::from_ref(&mine), "pv_x")
            .await
            .unwrap()
    );
    spend_admission(&h, &mine, "pv_x").await;
    assert!(
        raise_admitted_for(ks, std::slice::from_ref(&mine), "pv_x")
            .await
            .unwrap()
    );
    assert!(
        !raise_admitted_for(ks, std::slice::from_ref(&mine), "pv_y")
            .await
            .unwrap()
    );
    ks.insert_raw(
        format!("{RAISE_MARKER_PREFIX}{mine}\0z6MkOther").into_bytes(),
        b"not a marker".to_vec(),
    )
    .await
    .unwrap();
    assert!(
        raise_admitted_for(ks, std::slice::from_ref(&mine), "pv_y")
            .await
            .unwrap(),
        "its own unreadable marker refuses"
    );
}

/// #3283 review, S1: a routine change's marks are still lifted with its
/// reaped plan — only a revocation for compromise's outlive it.
#[tokio::test]
async fn a_lapsed_routine_retirement_is_lifted_by_the_sweep() {
    use crate::operations::dids::role_keys::mark_pending_retirements;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let pk = record(&h, &added).await.public_key;
    let log_did = h.head(&did).await.record.did;
    let claimed = claimed_removal(&h, &log_did, "retireKey", &[(added.clone(), pk)]).await;
    mark_pending_retirements(&h.state.keys_ks, claimed.plan(), &log_did, false)
        .await
        .unwrap();
    assert!(!in_force(&h, &added).await);
    let preview_id = claimed.plan().preview_id.clone();
    h.plans().release(claimed).await.unwrap();
    let swept = sweep_at(
        &h,
        affinidi_time::unix_seconds(crate::clock::now()) + 2 * 86_400,
    )
    .await;
    assert!(
        swept.reaped.iter().any(|(id, _)| id == &preview_id),
        "{:?}",
        swept.reaped
    );
    assert!(in_force(&h, &added).await, "lifted with its plan");
}

async fn call_revoke_as(h: &H, caller: &Caller, type_uri: &str, payload: Value) -> Value {
    body(
        &crate::trust_tasks::dids_keys_revoke::handle_keys_revoke(
            &h.state,
            &caller.auth,
            doc_with(&caller.auth.did, type_uri, payload),
        )
        .await,
    )
}

/// CONVENTIONS 0.4 §14 items 6 and 7: revoke 1.2 cannot name an ML-KEM key
/// (`vta/dids:unsupportedKeyType`); revoke 1.3 revokes one, replaced — when
/// asked — only by an ML-KEM key of the same or a higher parameter set, never
/// by X25519; an X25519 key is never replaced by an ML-KEM one.
#[tokio::test]
async fn an_ml_kem_1024_key_is_revoked_by_1_3_and_refused_by_1_2() {
    const REVOKE_1_3: &str = "https://trusttasks.org/spec/vta/dids/keys/revoke/1.3";
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let key = super::retire::added_ml_kem(&h, &sa, &did).await;
    let base = json!({
        "did": did, "role": "messaging", "verificationMethod": key,
        "compromisedSince": SINCE, "dryRun": true,
    });
    let b = call_revoke_as(&h, &sa, REVOKE, base.clone()).await;
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");

    let mut to_x25519 = base.clone();
    to_x25519["replacement"] = json!({ "keyType": "x25519" });
    let b = call_revoke_as(&h, &sa, REVOKE_1_3, to_x25519).await;
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");

    let b = call_revoke_as(&h, &sa, REVOKE_1_3, base.clone()).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert_eq!(b["payload"]["keys"][0]["keyType"], "mlkem1024", "{b}");

    let mut replaced = base.clone();
    replaced["replacement"] = json!({ "keyType": "mlkem1024" });
    let b = call_revoke_as(&h, &sa, REVOKE_1_3, replaced).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert!(
        b["payload"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["state"] == "pending" && k["keyType"] == "mlkem1024"),
        "{b}"
    );

    // The X25519 messaging key is not replaced by an ML-KEM one.
    let x25519 = role_ids(&h.head(&did).await.document, "messaging")
        .into_iter()
        .find(|vm| *vm != key)
        .unwrap();
    let b = call_revoke_as(
        &h,
        &sa,
        REVOKE_1_3,
        json!({
            "did": did, "role": "messaging", "verificationMethod": x25519,
            "compromisedSince": SINCE, "replacement": { "keyType": "mlkem1024" },
            "dryRun": true,
        }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{b}");
}

/// VTI-KEY-182, VTI-KEY-125: revoke 1.3 for compromise of an ML-KEM-1024 key
/// takes over another active record of the stolen material, as 1.2 does for
/// a classical key (`vti_key_182_another_record_of_the_material_never_vetoes_its_revocation`).
#[tokio::test]
async fn vti_key_182_revoke_1_3_takes_a_foreign_record_of_an_ml_kem_key() {
    const REVOKE_1_3: &str = "https://trusttasks.org/spec/vta/dids/keys/revoke/1.3";
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let stolen = super::retire::added_ml_kem(&h, &sa, &did).await;
    let own = record(&h, &stolen).await;
    plant_imported_copy(&h, &own, "imported-by-the-thief").await;
    let (_, applied) = h
        .through(
            &sa,
            json!({ "did": did, "role": "messaging", "verificationMethod": stolen, "compromisedSince": SINCE }),
            |p| call_revoke_as(&h, &sa, REVOKE_1_3, p),
        )
        .await;
    assert_eq!(applied["outcome"], "applied", "{applied}");
    for id in [stolen.as_str(), "imported-by-the-thief"] {
        assert_eq!(
            record(&h, id).await.status,
            vta_sdk::keys::KeyStatus::Revoked,
            "{id}"
        );
        assert!(!in_force(&h, id).await, "{id}");
    }
    let audit = h.audit_text().await;
    assert!(
        audit.contains("foreignRecord=imported-by-the-thief"),
        "{audit}"
    );
}

/// Step 10f, VTI-KEY-182: revoking a rotation's predecessor for compromise
/// closes its record — the revocation the cause, though the change retires
/// the staged successor with it — and `keys/list` states the rotation
/// `aborted`, exactly, with the compromise still its own record
/// (VTI-KEY-120).
#[tokio::test]
async fn step_10f_a_revocation_closes_the_rotations_record() {
    use vta_key_roles::rotation_record::EndCause;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (old, _, rotation_id, _) = rotated(&h, &sa, &did).await;
    let (_, applied) = revoke(
        &h,
        &sa,
        json!({ "did": did, "role": "operational", "verificationMethod": old, "compromisedSince": SINCE }),
    )
    .await;
    let rec = h.rotation_record(&did, &rotation_id).await.unwrap();
    let end = rec.ended.as_ref().expect("closed");
    assert_eq!(end.cause, EndCause::PredecessorRevoked);
    assert_eq!(
        end.in_version_id.as_deref(),
        applied["newVersionId"].as_str()
    );

    let custody = super::retire::listed_history(&h, &sa, &did).await;
    let records = super::retire::of_role(&custody, "operational");
    let rotation = records
        .iter()
        .find(|r| r["rotationId"] == rotation_id.as_str())
        .unwrap_or_else(|| panic!("{custody:#}"));
    assert_eq!(rotation["state"], "aborted");
    assert_eq!(rfc3339_secs(&rotation["endedAt"]), end.at);
    assert!(
        records.iter().any(|r| r["kind"] == "compromise"),
        "the revocation stays its own record: {custody:#}"
    );
}
