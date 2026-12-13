//! `vta/dids/keys/retire/1.1` and `1.2` end to end through the handler, over
//! identities `vta/dids/create/1.3` created and roles `keys/add` and
//! `keys/rotate` changed (key-roles plan, step 10; CONVENTIONS §7, §9.1,
//! §10.2, §10.3, §12). A child of the rotation tests, whose harness it shares.

use serde_json::{Value, json};
use vta_key_roles::key_use::KeyUse;

use super::*;
use crate::operations::key_custody::key_out_of_force;

const RETIRE: &str = "https://trusttasks.org/spec/vta/dids/keys/retire/1.2";
const RETIRE_1_1: &str = "https://trusttasks.org/spec/vta/dids/keys/retire/1.1";

async fn call_retire(h: &H, caller: &Caller, type_uri: &str, payload: Value) -> Value {
    body(
        &crate::trust_tasks::dids_keys_retire::handle_keys_retire(
            &h.state,
            &caller.auth,
            doc_with(&caller.auth.did, type_uri, payload),
        )
        .await,
    )
}

/// Preview (held), approve and apply a retirement: the held preview and the
/// applied response.
async fn retire(h: &H, caller: &Caller, payload: Value) -> (Value, Value) {
    h.through(caller, payload, |p| call_retire(h, caller, RETIRE, p))
        .await
}

async fn dry(h: &H, caller: &Caller, mut payload: Value) -> Value {
    payload["dryRun"] = json!(true);
    call_retire(h, caller, RETIRE, payload).await
}

async fn in_force(h: &H, key_id: &str) -> bool {
    key_out_of_force(&h.state.keys_ks, key_id).await.is_none()
}

async fn has_schedule(h: &H, key_id: &str) -> bool {
    schedule(&h.state.keys_ks, key_id).await.unwrap().is_some()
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

/// CONVENTIONS §9.1, VTI-KEY-125, `vta/dids/keys/retire/1.2` *Conformance*
/// item 3: a retired key leaves its relationship, `keyRoles` and
/// `verificationMethod`, `revoked` is never set, the entry also moves the
/// update key, preview equals apply — and the key's record is retired with the
/// change, so it is used for nothing at any door, never to return.
#[tokio::test]
async fn vti_key_125_a_retired_key_leaves_the_identity_and_is_used_for_nothing() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    assert!(in_force(&h, &added).await);
    let at = h.head(&did).await.version_id;

    let (preview, applied) = retire(
        &h,
        &sa,
        json!({
            "did": did,
            "verificationMethod": added,
            "role": "operational",
            "expectedVersionId": at,
            "reason": "no longer needed",
        }),
    )
    .await;
    let preview = &preview["preview"];
    assert_eq!(
        ops(preview),
        ["retireKey", "rotateUpdateKey", "commitUpdateKey"]
    );
    assert_eq!(preview["changes"][0]["verificationMethod"], added.as_str());
    let after = h.head(&did).await;
    assert_eq!(after.document, preview["document"], "preview equals apply");
    assert_eq!(applied["newVersionId"], after.version_id.as_str());
    let text = after.document.to_string();
    assert!(!text.contains(added.split_once('#').unwrap().1), "removed");
    assert!(!text.contains("revoked"), "CONVENTIONS §9.1: never revoked");
    assert_eq!(role_ids(&after.document, "operational").len(), 1);
    assert!(applied.get("rotation").is_none(), "no rotation was ended");
    let key = &applied["keys"][0];
    assert_eq!(key["state"], "retired");
    assert_eq!(key["relationships"], json!([]));
    assert_eq!(key["removedInVersionId"], after.version_id.as_str());
    assert!(key["custody"].get("destroyed").is_none(), "operational");

    assert_eq!(
        record(&h, &added).await.status,
        vta_sdk::keys::KeyStatus::Revoked,
        "the record goes with the change"
    );
    every_door_refuses(&h, &sa, &did, &added).await;
    // Gone from the document: it cannot be retired again.
    let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": added })).await;
    assert_eq!(code(&b), "vta/dids:keyNotFound", "{b}");
    let audit = h.audit_text().await;
    assert!(audit.contains("did.keys.retire"));
    assert!(audit.contains("did.keys.preview"));
}

/// CONVENTIONS §10.2 phase 4: the predecessor of a rotation is retired no
/// earlier than the switch (`notYetActive`, retryable); after it, retiring it
/// completes the rotation — its schedule ends, so the role is no longer held —
/// and a retired attestation key is destroyed (CONVENTIONS §10.3, audited
/// `did.keys.destroy`).
#[tokio::test]
async fn conventions_10_2_retiring_the_predecessor_completes_a_rotation_after_the_switch() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let before = role_ids(&h.head(&did).await.document, "attestation");
    let old = before[0].clone();
    let (_, rotated) = h
        .rotate(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "attestation", "replace": [old] }),
        )
        .await;
    let rotation = &rotated["rotation"];
    let rotation_id = rotation["rotationId"].as_str().unwrap().to_string();
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let payload = json!({
        "did": did,
        "verificationMethod": old,
        "role": "attestation",
        "rotationId": rotation_id,
    });

    let b = dry(&h, &sa, payload.clone()).await;
    assert_eq!(code(&b), "vta/dids/keys/retire:notYetActive", "{b}");
    assert!(
        in_force(&h, &old).await,
        "the predecessor is still the key in use"
    );

    let switch = rfc3339_secs(&rotation["activatesAt"]);
    h.advance(&rotation_id, switch - chrono::Utc::now().timestamp() + 1)
        .await;
    let (_, applied) = retire(&h, &sa, payload).await;
    let r = &applied["rotation"];
    assert_eq!(r["state"], "completed", "{applied:#}");
    assert_eq!(r["kind"], "planned");
    assert_eq!(r["predecessors"], json!([old]));
    assert_eq!(r["successors"], json!([new]));
    assert_eq!(applied["keys"][0]["custody"]["destroyed"], true);
    assert_eq!(applied["keys"][1]["verificationMethod"], new.as_str());
    assert_eq!(applied["keys"][1]["state"], "active");

    let doc = h.head(&did).await.document;
    let mut expected: Vec<String> = before[1..].to_vec();
    expected.push(new.clone());
    assert_eq!(role_ids(&doc, "attestation"), expected);
    assert!(!in_force(&h, &old).await);
    assert!(in_force(&h, &new).await, "the successor is the key in use");
    assert!(!has_schedule(&h, &old).await && !has_schedule(&h, &new).await);
    every_door_refuses(&h, &sa, &did, &old).await;
    // The rotation no longer holds the role.
    let b = h
        .call(
            &sa,
            ROTATE,
            json!({ "did": did, "role": "attestation", "dryRun": true }),
        )
        .await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert!(h.audit_text().await.contains("did.keys.destroy"));
}

/// CONVENTIONS §10.2: "MAY abort at any phase before retirement by retiring
/// the successor". Before the switch the predecessor stays the key in use and
/// the rotation is `aborted`; the successor, never used, is retired for good.
#[tokio::test]
async fn conventions_10_2_retiring_the_successor_before_the_switch_aborts_a_rotation() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let old = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let new = rotated["rotation"]["successors"][0]
        .as_str()
        .unwrap()
        .to_string();
    let ca = Caller::context_admin();
    let (_, applied) = retire(
        &h,
        &ca,
        json!({ "did": did, "verificationMethod": new, "role": "operational" }),
    )
    .await;
    assert_eq!(applied["rotation"]["state"], "aborted", "{applied:#}");
    assert_eq!(applied["keys"][1]["verificationMethod"], old.as_str());
    assert_eq!(applied["keys"][1]["state"], "active");
    let doc = h.head(&did).await.document;
    assert_eq!(role_ids(&doc, "operational"), std::slice::from_ref(&old));
    assert!(
        in_force(&h, &old).await,
        "the predecessor is the key in use"
    );
    assert!(h.may(&old, KeyUse::GeneralSigning).await);
    assert!(
        !in_force(&h, &new).await,
        "the successor is retired for good"
    );
    assert!(!has_schedule(&h, &old).await && !has_schedule(&h, &new).await);
    every_door_refuses(&h, &sa, &did, &new).await;
}

/// `vta/dids:wouldEmptyRole`: a role keeps a key in use. The only key of a
/// role is refused; so is a successor after the switch, which leaves its
/// predecessor `retiring` — from the successor's first use it signs nothing
/// again (VTI-KEY-122), so it is never brought back.
#[tokio::test]
async fn a_retirement_leaving_a_role_with_no_key_in_use_is_would_empty_role() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let only = role_ids(&h.head(&did).await.document, "messaging")[0].clone();
    let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": only })).await;
    assert_eq!(code(&b), "vta/dids:wouldEmptyRole", "{b}");

    let old = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &rotated["rotation"];
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    h.advance(
        rotation["rotationId"].as_str().unwrap(),
        switch - chrono::Utc::now().timestamp() + 1,
    )
    .await;
    let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": new })).await;
    assert_eq!(code(&b), "vta/dids:wouldEmptyRole", "{b}");
    assert!(!in_force(&h, &old).await, "the predecessor stays retiring");
}

/// The rules are read again at the apply: a successor previewed for an abort
/// before the switch, applied after it, is refused (`wouldEmptyRole`) and
/// nothing is published — the predecessor is never brought back into use.
#[tokio::test]
async fn an_abort_applied_after_the_switch_is_refused_and_publishes_nothing() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &rotated["rotation"];
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let payload = json!({ "did": did, "verificationMethod": new });
    let held = call_retire(&h, &sa, RETIRE, payload.clone()).await;
    let preview_id = held["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let mut apply = payload;
    apply["previewId"] = preview_id;
    let held = call_retire(&h, &sa, RETIRE, apply.clone()).await;
    h.approve(&sa, &held).await;
    let before = h.head(&did).await.version_id;
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    h.advance(
        rotation["rotationId"].as_str().unwrap(),
        switch - chrono::Utc::now().timestamp() + 1,
    )
    .await;
    let b = call_retire(&h, &sa, RETIRE, apply).await;
    assert_eq!(code(&b), "vta/dids:wouldEmptyRole", "{b}");
    assert_eq!(h.head(&did).await.version_id, before, "nothing published");
    assert!(in_force(&h, &new).await, "the successor is the key in use");
}

/// CONVENTIONS §7 and `vta/dids/keys/retire/1.2` *Conformance* item 1: a key
/// not in the stated role or rotation is `keyNotFound`; `update` and
/// `authenticator` are `notApplicableToRole`; `attestation` is a
/// super-admin's.
#[tokio::test]
async fn keys_out_of_place_and_cells_not_held_are_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let ca = Caller::context_admin();
    let (did, _) = h.create(&sa).await;
    let doc = h.head(&did).await.document;
    let attestation = role_ids(&doc, "attestation")[0].clone();
    let added = added_operational(&h, &sa, &did).await;

    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "verificationMethod": added, "role": "messaging" }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids:keyNotFound", "wrong role: {b}");
    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "verificationMethod": added, "rotationId": "pv_none" }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids:keyNotFound", "no such rotation: {b}");
    for role in ["update", "authenticator"] {
        let b = dry(
            &h,
            &sa,
            json!({ "did": did, "verificationMethod": added, "role": role }),
        )
        .await;
        assert_eq!(code(&b), "vta/dids:notApplicableToRole", "{role}: {b}");
    }
    let b = dry(
        &h,
        &ca,
        json!({ "did": did, "verificationMethod": attestation }),
    )
    .await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
    let b = dry(&h, &ca, json!({ "did": did, "verificationMethod": added })).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    // 1.1 is served too.
    let mut payload = json!({ "did": did, "verificationMethod": added, "dryRun": true });
    let b = call_retire(&h, &sa, RETIRE_1_1, payload.clone()).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    payload["did"] = json!("did:webvh:QmNone:none.example");
    let b = call_retire(&h, &sa, RETIRE_1_1, payload).await;
    assert_eq!(code(&b), "vta/dids:notFound", "{b}");
}

/// A level-1 identity is `notKeyRoleIdentity`; the VTA's own identity is
/// refused (it signs as itself with keys loaded at boot), audited.
#[tokio::test]
async fn level_one_and_the_vtas_own_identity_are_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let legacy = h.level_one().await;
    let vm = h.head(&legacy).await.document["verificationMethod"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let b = dry(&h, &sa, json!({ "did": legacy, "verificationMethod": vm })).await;
    assert_eq!(code(&b), "vta/dids:notKeyRoleIdentity", "{b}");

    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    h.state.config.write().await.vta_did = Some(did.clone());
    let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": added })).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("own identity"), "{b}");
    assert!(h.audit_text().await.contains("reason=ownIdentity"));
    assert!(in_force(&h, &added).await);
}
