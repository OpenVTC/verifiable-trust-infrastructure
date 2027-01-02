//! `vta/dids/keys/retire/1.1`, `1.2` and `1.3` end to end through the handler, over
//! identities `vta/dids/create/1.3` created and roles `keys/add` and
//! `keys/rotate` changed (key-roles plan, step 10; CONVENTIONS §7, §9.1,
//! §10.2, §10.3, §12). A child of the rotation tests, whose harness it shares.

use serde_json::{Value, json};
use vta_key_roles::key_use::KeyUse;

use super::*;
use crate::error::AppError;
use crate::operations::key_custody::key_out_of_force;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

const RETIRE: &str = "https://trusttasks.org/spec/vta/dids/keys/retire/1.2";
const RETIRE_1_1: &str = "https://trusttasks.org/spec/vta/dids/keys/retire/1.1";
const RETIRE_1_3: &str = "https://trusttasks.org/spec/vta/dids/keys/retire/1.3";
const ADD_1_4: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.4";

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
    // The caller's reason, although no rotation keeps it (CONVENTIONS §12).
    assert!(audit.contains("statedReason=no longer needed"), "{audit}");
}

/// CONVENTIONS §12: a caller's reason stands in the row of a refused
/// retirement too, as one line and cut in the middle where it is long.
#[tokio::test]
async fn a_refused_retirement_is_audited_with_its_reason() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let only = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    let reason = format!("first\nsecond {} last", "x".repeat(400));
    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "verificationMethod": only, "reason": reason }),
    )
    .await;
    assert_eq!(code(&b), "vta/dids:wouldEmptyRole", "{b}");
    let audit = h.audit_text().await;
    assert!(audit.contains("statedReason=firstsecond xxx"), "{audit}");
    assert!(audit.contains("xxx last"), "{audit}");
    assert!(!audit.contains(&"x".repeat(200)), "{audit}");
}

/// CONVENTIONS §10.2 phase 4: the predecessor of a rotation is retired no
/// earlier than the switch (`notYetActive`, retryable); after it, retiring it
/// completes the rotation — its schedule ends, so the role is no longer held.
/// A level-2 attestation key is derived and so not destroyed: nothing claims
/// it was (#3271 review; VTI-KEY-125's divergence is in Appendix F).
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
    h.advance(
        &rotation_id,
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
    let (_, applied) = retire(&h, &sa, payload).await;
    let r = &applied["rotation"];
    assert_eq!(r["state"], "completed", "{applied:#}");
    assert_eq!(r["kind"], "planned");
    assert_eq!(r["predecessors"], json!([old]));
    assert_eq!(r["successors"], json!([new]));
    assert!(
        applied["keys"][0]["custody"].get("destroyed").is_none(),
        "a derived key is not destroyed: {applied:#}"
    );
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
    let audit = h.audit_text().await;
    assert!(!audit.contains("did.keys.destroy"), "nothing was destroyed");
    assert!(audit.contains("destroyed=false"));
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
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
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
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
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
    // #3271 review: authority is checked before anything about the key is
    // read — a caller without it learns no `keyNotFound`, no rotation timing.
    let b = dry(
        &h,
        &ca,
        json!({ "did": did, "verificationMethod": attestation, "rotationId": "pv_none" }),
    )
    .await;
    assert_eq!(code(&b), "permissionDenied", "before the rotation: {b}");
    let b = dry(
        &h,
        &ca,
        json!({ "did": did, "verificationMethod": "#nothing", "role": "attestation" }),
    )
    .await;
    assert_eq!(code(&b), "permissionDenied", "before the lookup: {b}");
    let initiator = Caller {
        sk: SigningKey::from_bytes(&[0x75; 32]),
        auth: auth_as(
            &did_key(&SigningKey::from_bytes(&[0x75; 32])).0,
            Role::Initiator,
            &[CONTEXT],
        ),
    };
    let b = dry(
        &h,
        &initiator,
        json!({ "did": did, "verificationMethod": "#nothing" }),
    )
    .await;
    assert!(
        matches!(code(&b).as_str(), "permissionDenied" | "vta/dids:notFound"),
        "an initiator learns nothing of the key: {b}"
    );
    // A context administrator of another context does not reach it.
    let elsewhere = Caller {
        sk: SigningKey::from_bytes(&[0x76; 32]),
        auth: auth_as(
            &did_key(&SigningKey::from_bytes(&[0x76; 32])).0,
            Role::Admin,
            &["other-context"],
        ),
    };
    let b = dry(
        &h,
        &elsewhere,
        json!({ "did": did, "verificationMethod": added }),
    )
    .await;
    assert_eq!(
        code(&b),
        "vta/dids:notFound",
        "another context's admin: {b}"
    );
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

// ---- #3271 review ----

const HOST_ID: &str = "stub-host";

/// Register the stub DID hosting service as [`HOST_ID`], its DID resolvable,
/// so identities created with it are published there.
pub(super) async fn hosted(h: &mut H) -> vta_test_support::StubWebvhHost {
    let host = vta_test_support::StubWebvhHost::start().await;
    let doc: affinidi_tdk::did_common::Document = serde_json::from_value(
        vta_test_support::StubWebvhHost::server_did_document(host.base_url()),
    )
    .unwrap();
    h.state
        .did_resolver
        .as_mut()
        .unwrap()
        .add_did_document(vta_test_support::STUB_WEBVH_SERVER_DID, doc)
        .await;
    crate::test_support::seed_webvh_server(
        &h.state.webvh_ks,
        HOST_ID,
        vta_test_support::STUB_WEBVH_SERVER_DID,
    )
    .await;
    host
}

/// A level-2 key-role identity published on the stub hosting service.
pub(super) async fn create_hosted(h: &H, caller: &Caller) -> String {
    let call = |payload: Value| async {
        body(
            &crate::trust_tasks::dids_create::handle_create(
                &h.state,
                &caller.auth,
                doc_with(&caller.auth.did, CREATE, payload),
            )
            .await,
        )
    };
    let payload = json!({
        "contextId": CONTEXT,
        "method": "webvh",
        "template": "vtc-key-roles",
        "templateVars": { "URL": "https://vtc.example" },
        "assuranceLevel": 2,
        "methodParameters": { "serverId": HOST_ID },
    });
    let mut dry = payload.clone();
    dry["dryRun"] = json!(true);
    let b = call(dry).await;
    let mut apply = payload;
    apply["previewId"] = b["payload"]["preview"]["previewId"].clone();
    let held = call(apply.clone()).await;
    h.approve(caller, &held).await;
    let b = call(apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    b["payload"]["did"].as_str().unwrap().to_string()
}

/// Every pending retirement behaves as it will `secs` from now: the time it
/// was marked brought `secs` nearer — with [`H::advance`], time passing.
async fn age_marks(h: &H, secs: i64) {
    for (key, raw) in h
        .state
        .keys_ks
        .prefix_iter_raw(crate::operations::dids::role_keys::RETIRE_PENDING_PREFIX)
        .await
        .unwrap()
    {
        let mut m: Value = serde_json::from_slice(&raw).unwrap();
        if let Some(t) = m["markedAt"].as_i64() {
            m["markedAt"] = json!(t - secs);
        }
        h.state
            .keys_ks
            .insert_raw(key, serde_json::to_vec(&m).unwrap())
            .await
            .unwrap();
    }
}

/// An abort of a rotation of `did`'s `operational` role, applied with the
/// host refusing the publish: the plan holds its signed entry, the successor
/// out of force since before the switch. The predecessor, the successor, the
/// rotation's id, its switch and the apply request.
async fn abort_left_unconfirmed(
    h: &H,
    host: &vta_test_support::StubWebvhHost,
    sa: &Caller,
    did: &str,
) -> (String, String, String, i64, Value) {
    let old = role_ids(&h.head(did).await.document, "operational")[0].clone();
    let (_, rotated) = h
        .rotate(sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &rotated["rotation"];
    let rotation_id = rotation["rotationId"].as_str().unwrap().to_string();
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    let payload = json!({ "did": did, "verificationMethod": new });
    let held = call_retire(h, sa, RETIRE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = held["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = call_retire(h, sa, RETIRE, apply.clone()).await;
    h.approve(sa, &held).await;
    host.fail_next_publishes(1);
    let b = call_retire(h, sa, RETIRE, apply.clone()).await;
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    let plan = h
        .plans()
        .get(apply["previewId"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(plan.holds_signed_entry(), "the signed entry is held");
    assert!(
        !in_force(h, &new).await,
        "out of force from before the publish"
    );
    (old, new, rotation_id, switch, apply)
}

/// Let the apply lease of the plan `apply` names lapse, so the same request
/// resumes it.
pub(super) async fn lapse_lease(h: &H, apply: &Value) {
    let preview_id = apply["previewId"].as_str().unwrap();
    let mut lapsed = h.plans().get(preview_id).await.unwrap().unwrap();
    lapsed.state = vta_key_roles::plan::PlanState::Applying {
        since: affinidi_time::unix_seconds(crate::clock::now()) - 600,
    };
    h.state
        .dids_plans_ks
        .insert(format!("plan:{preview_id}"), &lapsed)
        .await
        .unwrap();
}

/// #3271 review, should-fix 1: an abort signed before the switch and
/// published — resumed — after it gives the role back its predecessor. The
/// successor went out of force while still `staged`, so it was never used,
/// and the predecessor is the key in use again (CONVENTIONS §10.2,
/// VTI-KEY-122): the role keeps a usable key however late the entry lands.
#[tokio::test]
async fn an_abort_resumed_after_the_switch_gives_the_role_back_its_predecessor() {
    let mut h = H::new().await;
    let host = hosted(&mut h).await;
    let sa = Caller::super_admin();
    let did = create_hosted(&h, &sa).await;
    let (old, new, rotation_id, switch, apply) = abort_left_unconfirmed(&h, &host, &sa, &did).await;
    // Time passes beyond the switch, the pending retirement with it.
    let secs = switch - affinidi_time::unix_seconds(crate::clock::now()) + 1;
    h.advance(&rotation_id, secs).await;
    age_marks(&h, secs).await;
    lapse_lease(&h, &apply).await;

    let b = call_retire(&h, &sa, RETIRE, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let applied = &b["payload"];
    assert_eq!(applied["rotation"]["state"], "aborted", "{applied:#}");
    assert_eq!(applied["keys"][1]["verificationMethod"], old.as_str());
    assert_eq!(applied["keys"][1]["state"], "active", "{applied:#}");
    assert_eq!(
        role_ids(&h.head(&did).await.document, "operational"),
        std::slice::from_ref(&old)
    );
    assert!(
        in_force(&h, &old).await,
        "the predecessor is the key in use"
    );
    assert!(h.may(&old, KeyUse::GeneralSigning).await);
    assert!(!in_force(&h, &new).await);
    assert!(!has_schedule(&h, &old).await && !has_schedule(&h, &new).await);
    every_door_refuses(&h, &sa, &did, &new).await;
}

/// The other side of the rule: a successor that went out of force only after
/// the switch may have been used, so its predecessor is never brought back
/// (VTI-KEY-122) — the role goes without, alerted, rather than the rule.
/// `vta/dids/keys/retire` refuses such an abort before it signs
/// (`wouldEmptyRole`, or the switch too near); this is the fail-safe under
/// it.
#[tokio::test]
async fn an_abort_marked_after_the_switch_never_brings_the_predecessor_back() {
    let mut h = H::new().await;
    let host = hosted(&mut h).await;
    let sa = Caller::super_admin();
    let did = create_hosted(&h, &sa).await;
    let (old, new, rotation_id, switch, apply) = abort_left_unconfirmed(&h, &host, &sa, &did).await;
    // The switch is brought into the past; the mark keeps its time.
    h.advance(
        &rotation_id,
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
    lapse_lease(&h, &apply).await;

    let b = call_retire(&h, &sa, RETIRE, apply).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    assert_eq!(b["payload"]["keys"][1]["state"], "retiring", "{b:#}");
    assert!(!in_force(&h, &old).await, "never brought back");
    assert!(!in_force(&h, &new).await);
    assert!(
        has_schedule(&h, &old).await,
        "the predecessor stays retiring"
    );
}

/// An abort before the switch must be applied well before it
/// (`ABORT_BEFORE_SWITCH_SECS`); nearer, it is refused.
#[tokio::test]
async fn an_abort_too_near_the_switch_is_refused() {
    use crate::operations::did_webvh::key_roles_retire::ABORT_BEFORE_SWITCH_SECS;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &rotated["rotation"];
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    h.advance(
        rotation["rotationId"].as_str().unwrap(),
        switch - affinidi_time::unix_seconds(crate::clock::now()) - ABORT_BEFORE_SWITCH_SECS / 2,
    )
    .await;
    let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": new })).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("too soon"), "{b}");
}

/// `vta/dids/keys/retire/1.2`: `expectedVersionId` is a precondition of the
/// apply too — `versionConflict`, before the plan is claimed.
#[tokio::test]
async fn an_apply_not_at_its_expected_version_is_version_conflict() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let payload = json!({ "did": did, "verificationMethod": added });
    let held = call_retire(&h, &sa, RETIRE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = held["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    apply["expectedVersionId"] = json!("1-QmNotTheHead");
    let b = call_retire(&h, &sa, RETIRE, apply).await;
    assert_eq!(code(&b), "vta/dids:versionConflict", "{b}");
    assert!(in_force(&h, &added).await);
}

/// 1.1 speaks `vta/dids/_shared/0.2`, whose `KeyType` cannot name ML-DSA-87:
/// such a key is retired by 1.2 and refused by 1.1.
#[tokio::test]
async fn an_ml_dsa_87_key_is_retired_by_1_2_and_refused_by_1_1() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let applied = h
        .add(
            &sa,
            json!({ "did": did, "role": "operational", "keyType": "mldsa87" }),
        )
        .await;
    let key = applied["keys"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string();
    let payload = json!({ "did": did, "verificationMethod": key, "dryRun": true });
    let b = call_retire(&h, &sa, RETIRE_1_1, payload.clone()).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("mldsa87"), "{b}");
    let b = call_retire(&h, &sa, RETIRE, payload).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert_eq!(b["payload"]["keys"][0]["keyType"], "mldsa87");
}

/// #3271 review, low 4: another role key of the same identity holding the
/// secret of the key being retired — its record at the same derivation path —
/// is never left usable: the retirement is refused, and nothing is planned.
#[tokio::test]
async fn a_role_key_of_the_same_secret_refuses_the_retirement() {
    use crate::operations::dids::role_keys::BINDING_PREFIX;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let template = record(&h, &added).await;
    // A sibling at the same path, bound to a role of the same identity.
    let sibling = format!("{did}#z6MkSameSecretSibling");
    plant_record(
        &h,
        &template,
        &sibling,
        Some(CONTEXT),
        "z6MkSameSecretSibling",
    )
    .await;
    let binding = h
        .state
        .keys_ks
        .get_raw(format!("{BINDING_PREFIX}{added}"))
        .await
        .unwrap()
        .expect("the added key is bound");
    h.state
        .keys_ks
        .insert_raw(format!("{BINDING_PREFIX}{sibling}"), binding.to_vec())
        .await
        .unwrap();
    let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": added })).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    // #3272 review: its own refusal, naming the identity's own key — not the
    // "another context's / imported / this VTA's own" one, which is alerted.
    let text = b.to_string();
    assert!(text.contains("own role keys"), "{b}");
    assert!(text.contains(&sibling), "{b}");
    assert!(!text.contains("another context"), "{b}");
    assert!(in_force(&h, &added).await && in_force(&h, &sibling).await);
}

// ---- #3272 review ----

/// #3272 review: the abort margin is applied when the request is applied,
/// not only when it was previewed. An abort previewed more than
/// `ABORT_BEFORE_SWITCH_SECS` before the switch and applied less than that
/// before it is refused, and nothing is published or marked.
#[tokio::test]
async fn an_abort_previewed_early_and_applied_inside_the_margin_is_refused() {
    use crate::operations::did_webvh::key_roles_retire::ABORT_BEFORE_SWITCH_SECS;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &rotated["rotation"];
    let rotation_id = rotation["rotationId"].as_str().unwrap();
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    assert!(switch - affinidi_time::unix_seconds(crate::clock::now()) > ABORT_BEFORE_SWITCH_SECS);
    let payload = json!({ "did": did, "verificationMethod": new });
    let held = call_retire(&h, &sa, RETIRE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = held["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = call_retire(&h, &sa, RETIRE, apply.clone()).await;
    h.approve(&sa, &held).await;
    let before = h.head(&did).await.version_id;
    // The switch is now half the margin away.
    h.advance(
        rotation_id,
        switch - affinidi_time::unix_seconds(crate::clock::now()) - ABORT_BEFORE_SWITCH_SECS / 2,
    )
    .await;
    let b = call_retire(&h, &sa, RETIRE, apply).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("too soon"), "{b}");
    assert_eq!(h.head(&did).await.version_id, before, "nothing published");
    assert!(
        !crate::operations::dids::role_keys::retirement_pending(&h.state.keys_ks, &new)
            .await
            .unwrap(),
        "nothing marked"
    );
}

/// #3272 review: the margin is checked again just before the pending
/// retirement is marked — after the apply has waited on the identity's lock
/// and signed — so a stall between the judgement and the mark never marks an
/// abort late (`role_keys::mark_pending_retirements`). Past the switch, the
/// mark is refused when the role would be left with no key in use.
#[tokio::test]
async fn a_late_abort_is_refused_at_the_mark() {
    use crate::operations::did_webvh::key_roles_retire::ABORT_BEFORE_SWITCH_SECS;
    use crate::operations::dids::role_keys::{mark_pending_retirements, retirement_pending};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &rotated["rotation"];
    let rotation_id = rotation["rotationId"].as_str().unwrap();
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    let held = call_retire(
        &h,
        &sa,
        RETIRE,
        json!({ "did": did, "verificationMethod": new }),
    )
    .await;
    let preview_id = held["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let plan = h.plans().get(&preview_id).await.unwrap().unwrap();

    // Judged well before the switch; marked inside the margin.
    h.advance(
        rotation_id,
        switch - affinidi_time::unix_seconds(crate::clock::now()) - ABORT_BEFORE_SWITCH_SECS / 2,
    )
    .await;
    let e = mark_pending_retirements(&h.state.keys_ks, &plan, &did, false)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("too soon"), "{e}");
    assert!(!retirement_pending(&h.state.keys_ks, &new).await.unwrap());

    // Marked past the switch: the predecessor is retiring, no other key of
    // the role is in use (VTI-KEY-122).
    h.advance(rotation_id, ABORT_BEFORE_SWITCH_SECS).await;
    let e = mark_pending_retirements(&h.state.keys_ks, &plan, &did, false)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("no key in use"), "{e}");
    assert!(!retirement_pending(&h.state.keys_ks, &new).await.unwrap());
}

// ---- key-roles step 10b: auto-retire at overlapUntil ----

use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_auto_retire::{
    AutoRetired, DID_KEYS_AUTO_RETIRE_ACTION, auto_retire_due,
};
use crate::operations::dids::DidStores;

/// One pass of the scheduled retirements.
async fn auto_retire_pass(h: &H) -> Vec<(String, AutoRetired)> {
    let config = h.state.config.read().await.clone();
    let deps =
        AppendDeps::from_app_state(&h.state, &config, h.state.did_resolver.as_ref().unwrap());
    auto_retire_due(&h.state, &deps).await.unwrap()
}

/// The `did.keys.autoRetire` audit rows naming `key_id`: each its actor,
/// outcome and detail, read from the stored envelope.
async fn auto_retire_rows(h: &H, key_id: &str) -> Vec<Value> {
    h.state
        .audit_ks
        .prefix_iter_raw("")
        .await
        .unwrap()
        .iter()
        .filter_map(|(_, raw)| serde_json::from_slice::<Value>(raw).ok())
        .map(|row| {
            let data = &row["event"]["data"];
            json!({
                "action": data["action"],
                "actor": row["actor_did_plain"],
                "outcome": data["outcome"],
                "detail": data["detail"],
            })
        })
        .filter(|row| {
            row["action"] == DID_KEYS_AUTO_RETIRE_ACTION
                && row["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains(&format!("verificationMethod={key_id} ")))
        })
        .collect()
}

/// Give `caller` a live ACL entry: the authority a scheduled retirement acts
/// on (CONVENTIONS §7, §12).
async fn grant(h: &H, caller: &Caller, role: Role, contexts: &[&str]) {
    let mut entry = vti_common::acl::AclEntry::new(&caller.auth.did, role, "test");
    entry.allowed_contexts = contexts.iter().map(|c| c.to_string()).collect();
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &entry)
        .await
        .unwrap();
}

/// Rotate `role` of `did` (`autoRetire` as given, absent reads as true) and
/// bring its overlap's end into the past: the predecessor, the successor and
/// the rotation id.
async fn rotated_past_overlap(
    h: &H,
    sa: &Caller,
    did: &str,
    role: &str,
    auto_retire: Option<bool>,
) -> (String, String, String) {
    let old = role_ids(&h.head(did).await.document, role)[0].clone();
    let mut payload = json!({ "did": did, "role": role, "replace": [old] });
    if let Some(a) = auto_retire {
        payload["autoRetire"] = json!(a);
    }
    let (_, rotated) = h.rotate(sa, ROTATE, payload).await;
    let rotation = &rotated["rotation"];
    let rotation_id = rotation["rotationId"].as_str().unwrap().to_string();
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let overlap_until = rfc3339_secs(&rotation["overlapUntil"]);
    h.advance(
        &rotation_id,
        overlap_until - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
    (old, new, rotation_id)
}

/// CONVENTIONS §10.2 phase 4, VTI-KEY-125: at `overlapUntil` the VTA retires
/// the predecessor itself, by the same entry `keys/retire` makes — out of the
/// document, its record retired, both schedule rows ended, the successor the
/// key in use — audited `did.keys.autoRetire` with the initiator as actor
/// (§12). A second pass finds nothing due (idempotent).
#[tokio::test]
async fn vti_key_125_auto_retire_retires_the_predecessor_at_overlap_until() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    // Another administrator created the identity; `sa` rotates it, so the
    // initiator is not the actor of every earlier row (#3275 review, T2).
    let creator = Caller::other_super_admin();
    let (did, _) = h.create(&creator).await;
    // Inside the overlap nothing is due.
    let old = role_ids(&h.head(&did).await.document, "attestation")[0].clone();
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
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    h.advance(
        &rotation_id,
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
    assert!(auto_retire_pass(&h).await.is_empty(), "inside the overlap");
    let overlap_until = rfc3339_secs(&rotation["overlapUntil"]);
    h.advance(&rotation_id, overlap_until - switch).await;
    let before = h.head(&did).await.version_id;

    let done = auto_retire_pass(&h).await;
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].0, old);
    let AutoRetired::Applied { version_id } = &done[0].1 else {
        panic!("{done:?}");
    };
    let after = h.head(&did).await;
    assert_ne!(after.version_id, before);
    assert_eq!(&after.version_id, version_id);
    assert!(!role_ids(&after.document, "attestation").contains(&old));
    assert!(role_ids(&after.document, "attestation").contains(&new));
    assert!(
        !after
            .document
            .to_string()
            .contains(old.split_once('#').unwrap().1),
        "removed from verificationMethod too"
    );
    assert!(!after.document.to_string().contains("revoked"), "§9.1");
    assert_eq!(
        record(&h, &old).await.status,
        vta_sdk::keys::KeyStatus::Revoked,
        "its record catches up"
    );
    assert!(!has_schedule(&h, &old).await && !has_schedule(&h, &new).await);
    assert!(in_force(&h, &new).await, "the successor is the key in use");
    every_door_refuses(&h, &sa, &did, &old).await;
    let rows = auto_retire_rows(&h, &old).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["outcome"], "success", "{rows:?}");
    assert_eq!(
        rows[0]["actor"],
        sa.auth.did.as_str(),
        "the initiator is the actor (CONVENTIONS §12)"
    );
    assert_ne!(rows[0]["actor"], creator.auth.did.as_str());
    assert!(
        rows[0]["detail"]
            .as_str()
            .unwrap()
            .contains("scheduled=true")
    );
    let audit = h.audit_text().await;
    assert!(!audit.contains("did.keys.destroy"), "nothing destroyed");

    // Idempotent: nothing left to do, nothing published.
    assert!(auto_retire_pass(&h).await.is_empty());
    assert_eq!(h.head(&did).await.version_id, after.version_id);
}

/// `autoRetire: false`: the VTA leaves the predecessor for a request; it is
/// `retired` in the gate from `overlapUntil` all the same (VTI-KEY-125).
#[tokio::test]
async fn auto_retire_false_is_left_for_a_request() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", Some(false)).await;
    assert!(auto_retire_pass(&h).await.is_empty());
    assert!(role_ids(&h.head(&did).await.document, "operational").contains(&old));
    assert!(!in_force(&h, &old).await, "retired in the gate");
}

/// VTI-KEY-226: a rotation of a DID handed over is its owner's to finish: the
/// pass leaves it alone and reports nothing, and takes it up when it is handed
/// back.
#[tokio::test]
async fn auto_retire_leaves_a_did_owned_elsewhere_alone() {
    use crate::operations::dids::holder_record::{HOLDER_PREFIX, Owner, Row};
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    let key = format!("{HOLDER_PREFIX}{did}");
    let row = Row {
        owner: Owner::Vta("did:web:other.example".into()),
        ..Default::default()
    };
    h.state.webvh_ks.insert(key.clone(), &row).await.unwrap();
    assert!(auto_retire_pass(&h).await.is_empty());
    assert!(auto_retire_rows(&h, &old).await.is_empty());
    h.state.webvh_ks.remove(key).await.unwrap();
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(done.as_slice(), [(_, AutoRetired::Applied { .. })]),
        "{done:?}"
    );
}

/// CONVENTIONS §7, §12: the VTA retires on the initiator's authority and no
/// other. With the initiator's ACL entry gone, narrowed below the role's cell
/// (as a rotation applied under a consent grant's delegated authority always
/// is) or expired, or their device disabled or wiped, nothing is retired —
/// fail closed: the predecessor stays
/// published and used for nothing. A standing condition, it is withheld: each
/// distinct state audited once, a repeat of it not again. Restored, the next
/// pass retires it.
#[tokio::test]
async fn auto_retire_fails_closed_without_the_initiators_authority() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "attestation", None).await;
    let at = h.head(&did).await.version_id;
    let withheld = |done: &[(String, AutoRetired)]| matches!(done, [(_, AutoRetired::Withheld { code, .. })] if code == "permissionDenied");

    // No entry at all.
    let done = auto_retire_pass(&h).await;
    assert!(withheld(&done), "{done:?}");
    assert_eq!(h.head(&did).await.version_id, at, "nothing published");
    assert!(!in_force(&h, &old).await, "still used for nothing");
    let rows = auto_retire_rows(&h, &old).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["outcome"], "denied");
    let detail = rows[0]["detail"].as_str().unwrap();
    assert!(detail.contains("code=permissionDenied") && detail.contains("withheld=true"));
    // The same state again: not audited again (#3275 review, L3).
    assert!(withheld(&auto_retire_pass(&h).await));
    assert_eq!(auto_retire_rows(&h, &old).await.len(), 1);

    // Narrowed to a context administrator: not the attestation cell. A new
    // state, so audited.
    grant(&h, &sa, Role::Admin, &[CONTEXT]).await;
    let done = auto_retire_pass(&h).await;
    assert!(withheld(&done), "{done:?}");
    assert_eq!(h.head(&did).await.version_id, at, "nothing published");
    assert_eq!(auto_retire_rows(&h, &old).await.len(), 2);

    // Expired.
    let mut entry = vti_common::acl::AclEntry::new(&sa.auth.did, Role::Admin, "test");
    entry.expires_at = Some(1);
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &entry)
        .await
        .unwrap();
    let done = auto_retire_pass(&h).await;
    assert!(withheld(&done), "{done:?}");

    // Its device disabled, or wiped: it could not send the request itself.
    for ended in ["disabledAt", "wipedAt"] {
        let mut device = json!({
            "deviceId": "dev-1",
            "displayName": "phone",
            "registeredAt": "2026-01-01T00:00:00Z",
        });
        device[ended] = json!("2026-01-02T00:00:00Z");
        let entry = vti_common::acl::AclEntry::new(&sa.auth.did, Role::Admin, "test")
            .with_device(Some(serde_json::from_value(device).unwrap()));
        vti_common::acl::store_acl_entry(&h.state.acl_ks, &entry)
            .await
            .unwrap();
        let done = auto_retire_pass(&h).await;
        assert!(withheld(&done), "{ended}: {done:?}");
        assert_eq!(h.head(&did).await.version_id, at, "nothing published");
    }

    // Restored: retired.
    grant(&h, &sa, Role::Admin, &[]).await;
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Applied { .. })]),
        "{done:?}"
    );
    assert!(!role_ids(&h.head(&did).await.document, "attestation").contains(&old));
}

/// A schedule row an earlier build wrote names no initiator: there is no
/// authority to retire on, so nothing is retired (fail closed).
#[tokio::test]
async fn a_schedule_without_an_initiator_is_not_auto_retired() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, rotation_id) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    for (key, raw) in h
        .state
        .keys_ks
        .prefix_iter_raw(SCHEDULE_PREFIX)
        .await
        .unwrap()
    {
        let mut s: Value = serde_json::from_slice(&raw).unwrap();
        if s["rotationId"] == rotation_id.as_str() {
            s.as_object_mut().unwrap().remove("initiatedBy");
            h.state
                .keys_ks
                .insert_raw(key, serde_json::to_vec(&s).unwrap())
                .await
                .unwrap();
        }
    }
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Withheld { code, reason })]
            if code == "permissionDenied" && reason.contains("no initiator")),
        "{done:?}"
    );
    assert!(role_ids(&h.head(&did).await.document, "operational").contains(&old));
    // Nothing fixes such a row: audited once, not every pass (#3275 review,
    // L3).
    auto_retire_pass(&h).await;
    assert_eq!(auto_retire_rows(&h, &old).await.len(), 1);
}

/// Another change to the identity outstanding — a preview awaiting its
/// step-up — holds the scheduled retirement back: it is never planned past
/// one, nor does it supersede the other caller's plan.
#[tokio::test]
async fn an_outstanding_change_defers_the_auto_retire() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    let other = Caller::other_super_admin();
    let held = h
        .call(&other, ROTATE, json!({ "did": did, "role": "messaging" }))
        .await;
    let preview_id = held["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Deferred(_))]),
        "{done:?}"
    );
    assert!(role_ids(&h.head(&did).await.document, "operational").contains(&old));
    let plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    assert_eq!(
        plan.state,
        vta_key_roles::plan::PlanState::Pending,
        "the other caller's plan is untouched"
    );
}

/// R2.1: a scheduled retirement planned by a pass that then stopped is applied
/// from its own plan by the next pass, not planned again.
#[tokio::test]
async fn a_pending_auto_retire_plan_is_applied_by_the_next_pass() {
    use crate::operations::did_webvh::key_roles_auto_retire::request_for;
    use crate::operations::did_webvh::key_roles_retire::{KeyRoleRetire, retire_scheduled};
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    let s = schedule(&h.state.keys_ks, &old).await.unwrap().unwrap();
    // The pass that stopped after its preview.
    let preview_id = {
        let config = h.state.config.read().await;
        let deps =
            AppendDeps::from_app_state(&h.state, &config, h.state.did_resolver.as_ref().unwrap());
        let (outcome, _) = retire_scheduled(
            &deps,
            DidStores::from_state(&h.state),
            &sa.auth,
            &request_for(&s),
        )
        .await;
        let Ok(KeyRoleRetire::Previewed { response, held }) = outcome else {
            panic!("{outcome:?}");
        };
        assert!(!held, "a scheduled retirement asks for no step-up");
        response["preview"]["previewId"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Applied { .. })]),
        "{done:?}"
    );
    assert!(
        h.plans().get(&preview_id).await.unwrap().is_none(),
        "its own plan was spent, not superseded"
    );
    assert!(!role_ids(&h.head(&did).await.document, "operational").contains(&old));
}

/// R2.1: a scheduled retirement whose publish was not confirmed holds its
/// signed entry; the next pass leaves it to the reconciler, which publishes
/// the same entry once the lease has passed and completes the rotation. The
/// predecessor is out of force throughout.
#[tokio::test]
async fn an_unconfirmed_auto_retire_is_finished_by_the_reconciler() {
    let mut h = H::new().await;
    let host = hosted(&mut h).await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let did = create_hosted(&h, &sa).await;
    let (old, new, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    let at = h.head(&did).await.version_id;
    host.fail_next_publishes(1);
    // Not confirmed is not refused: the entry may be published, and the
    // reconciler finishes it — deferred, never alerted or audited denied
    // (#3275 review, S3).
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Deferred(_))]),
        "{done:?}"
    );
    assert!(auto_retire_rows(&h, &old).await.is_empty());
    assert_eq!(h.head(&did).await.version_id, at, "not committed");
    assert!(!in_force(&h, &old).await);
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Deferred(_))]),
        "being applied: {done:?}"
    );

    let subject = vta_key_roles::plan::PlanSubject::Identity { did: did.clone() };
    let plan = h
        .plans()
        .in_flight_for(&subject)
        .await
        .unwrap()
        .pop()
        .expect("the scheduled retirement's plan holds its entry");
    assert!(plan.holds_signed_entry());
    let later = || affinidi_time::unix_seconds(crate::clock::now()) + 3_600;
    {
        let config = h.state.config.read().await;
        let deps =
            AppendDeps::from_app_state(&h.state, &config, h.state.did_resolver.as_ref().unwrap());
        crate::operations::did_webvh::key_role_reconcile::reconcile_stalled(&deps, &later)
            .await
            .unwrap();
    }
    assert_ne!(h.head(&did).await.version_id, at, "published and committed");
    assert!(!role_ids(&h.head(&did).await.document, "operational").contains(&old));
    assert!(!has_schedule(&h, &old).await && !has_schedule(&h, &new).await);
    assert!(in_force(&h, &new).await);
    assert!(auto_retire_pass(&h).await.is_empty());
}

// ---- #3275 review ----

/// #3275 review, S2, T1, T3: an abort whose apply stalled between its
/// judgement and its mark is refused at the mark, through the apply itself
/// (`MARK_CLOCK_SKEW` stands in for the stall). The plan, resumed from an
/// earlier attempt that died after marking, is handed back `Pending`, and
/// that attempt's mark is lifted: the successor is in force again, not left
/// out of force with nothing in flight to lift it.
#[tokio::test]
async fn an_abort_refused_at_the_mark_hands_its_plan_back_and_lifts_old_marks() {
    use crate::operations::did_webvh::key_roles_retire::ABORT_BEFORE_SWITCH_SECS;
    use crate::operations::dids::role_keys::{
        MARK_CLOCK_SKEW, RETIRE_PENDING_PREFIX, RetirementMark, retirement_pending,
    };
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation = &rotated["rotation"];
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    let payload = json!({ "did": did, "verificationMethod": new });
    let held = call_retire(&h, &sa, RETIRE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = held["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let preview_id = apply["previewId"].as_str().unwrap().to_string();
    let held = call_retire(&h, &sa, RETIRE, apply.clone()).await;
    h.approve(&sa, &held).await;
    let before = h.head(&did).await.version_id;

    // An earlier attempt claimed the plan, marked the successor and died
    // before holding its entry.
    let mark = RetirementMark {
        preview_id: preview_id.clone(),
        did: did.clone(),
        marked_at: Some(affinidi_time::unix_seconds(crate::clock::now()) - 600),
        also: Vec::new(),
    };
    h.state
        .keys_ks
        .insert(format!("{RETIRE_PENDING_PREFIX}{new}"), &mark)
        .await
        .unwrap();
    lapse_lease(&h, &apply).await;
    assert!(
        retirement_pending(&h.state.keys_ks, &new).await.unwrap(),
        "the dead attempt's mark"
    );

    // The resumed apply is judged well before the switch and marks inside
    // the margin.
    let skew =
        switch - affinidi_time::unix_seconds(crate::clock::now()) - ABORT_BEFORE_SWITCH_SECS / 2;
    MARK_CLOCK_SKEW
        .lock()
        .unwrap()
        .insert(preview_id.clone(), skew);
    let b = call_retire(&h, &sa, RETIRE, apply).await;
    MARK_CLOCK_SKEW.lock().unwrap().remove(&preview_id);
    assert_eq!(code(&b), "taskFailed", "{b}");
    assert!(b.to_string().contains("too soon"), "{b}");

    assert_eq!(h.head(&did).await.version_id, before, "nothing published");
    let plan = h.plans().get(&preview_id).await.unwrap().unwrap();
    assert_eq!(
        plan.state,
        vta_key_roles::plan::PlanState::Pending,
        "handed back for its request"
    );
    assert!(plan.prepared.is_none(), "no entry held");
    assert!(
        !retirement_pending(&h.state.keys_ks, &new).await.unwrap(),
        "the earlier attempt's mark is lifted"
    );
}

/// Allow everything but `vta/dids/keys/retire/1.2`, which `rule` decides.
async fn enforce_retire_rule(h: &H, rule: &str) {
    let rego = format!(
        "package vta.policy\nimport rego.v1\n\
         decision := {rule} if input.request.typeUri == \"{RETIRE}\"\n\
         decision := {{\"decision\": \"allow\"}} if input.request.typeUri != \"{RETIRE}\""
    );
    crate::policy::storage::store_policy(
        &h.state.policy_ks,
        &crate::policy::types::PolicyModule {
            id: "retire-rule".into(),
            name: "retire-rule".into(),
            description: None,
            module: rego,
            applies_to: vec![],
            priority: 0,
            enabled: true,
            version: 1,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            ext: Value::Null,
        },
    )
    .await
    .unwrap();
    h.state.config.write().await.policy.enforcement = true;
}

/// #3275 review, M1: the operator's policy rules are evaluated for the
/// retirement the VTA makes, under the initiator's identity, as the
/// pre-dispatch gate evaluates their request. A `deny` refuses it — nothing
/// published, audited — and with the rule gone the next pass retires.
#[tokio::test]
async fn a_policy_deny_refuses_the_auto_retire() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    let at = h.head(&did).await.version_id;
    enforce_retire_rule(
        &h,
        "{\"decision\": \"deny\", \"explanation\": \"change freeze\"}",
    )
    .await;
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Refused { code, reason })]
            if code == "permissionDenied" && reason.contains("change freeze")),
        "{done:?}"
    );
    assert_eq!(h.head(&did).await.version_id, at, "nothing published");
    assert!(role_ids(&h.head(&did).await.document, "operational").contains(&old));
    let rows = auto_retire_rows(&h, &old).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["outcome"], "denied");

    h.state.config.write().await.policy.enforcement = false;
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Applied { .. })]),
        "{done:?}"
    );
}

/// #3275 review, M1: a rule asking for consent (or a step-up) cannot be
/// answered by a retirement nobody is sending: withheld, fail closed.
#[tokio::test]
async fn a_policy_requiring_consent_withholds_the_auto_retire() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    enforce_retire_rule(
        &h,
        "{\"decision\": \"requireConsent\", \"requireConsent\": {\"approverSet\": \"ops\", \
         \"minApprovals\": 1, \"excludeRequester\": false}}",
    )
    .await;
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Withheld { code, reason })]
            if code == "permissionDenied" && reason.contains("requireConsent")),
        "{done:?}"
    );
    assert!(role_ids(&h.head(&did).await.document, "operational").contains(&old));
}

/// #3275 review, S4: the scheduled preview never supersedes a plan of the
/// initiator's — here one approved for the same role — even when it is made
/// after the pass read the plans: the compare-and-set refuses it, and the
/// initiator's plan is untouched.
#[tokio::test]
async fn a_scheduled_preview_never_supersedes_the_initiators_plan() {
    use crate::operations::did_webvh::key_roles_auto_retire::request_for;
    use crate::operations::did_webvh::key_roles_retire::{KeyRoleRetireError, retire_scheduled};
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    // The initiator's own change to the role, approved.
    let added = h
        .call(&sa, ADD, json!({ "did": did, "role": "operational" }))
        .await;
    let mut apply = json!({ "did": did, "role": "operational" });
    apply["previewId"] = added["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let theirs = apply["previewId"].as_str().unwrap().to_string();
    let held = h.call(&sa, ADD, apply).await;
    h.approve(&sa, &held).await;

    let s = schedule(&h.state.keys_ks, &old).await.unwrap().unwrap();
    let config = h.state.config.read().await.clone();
    let deps =
        AppendDeps::from_app_state(&h.state, &config, h.state.did_resolver.as_ref().unwrap());
    let (outcome, _) = retire_scheduled(
        &deps,
        DidStores::from_state(&h.state),
        &sa.auth,
        &request_for(&s),
    )
    .await;
    assert!(
        matches!(outcome, Err(KeyRoleRetireError::Wait(_))),
        "{outcome:?}"
    );
    let plan = h.plans().get(&theirs).await.unwrap().unwrap();
    assert_eq!(plan.state, vta_key_roles::plan::PlanState::Pending);
    assert!(plan.is_approved(), "the approved plan is untouched");
    // And the pass defers to it.
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Deferred(_))]),
        "{done:?}"
    );
}

/// #3275 review, L1: the identical retirement sent by hand and its step-up
/// declined is a spent plan, never resumed: the next pass replaces it and
/// retires the predecessor.
#[tokio::test]
async fn a_declined_identical_plan_does_not_hold_the_auto_retire() {
    use crate::operations::did_webvh::key_roles_auto_retire::request_for;
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    let s = schedule(&h.state.keys_ks, &old).await.unwrap().unwrap();
    let payload = request_for(&s);
    let held = call_retire(&h, &sa, RETIRE, payload.clone()).await;
    let mut apply = payload;
    apply["previewId"] = held["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let declined = apply["previewId"].as_str().unwrap().to_string();
    let held = call_retire(&h, &sa, RETIRE, apply).await;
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
    assert!(matches!(
        h.plans().get(&declined).await.unwrap().unwrap().state,
        vta_key_roles::plan::PlanState::Declined { .. }
    ));
    let done = auto_retire_pass(&h).await;
    assert!(
        matches!(&done[..], [(_, AutoRetired::Applied { .. })]),
        "{done:?}"
    );
    assert!(!role_ids(&h.head(&did).await.document, "operational").contains(&old));
}

/// #3275 review, S3, and re-review, L-c: a refusal is alerted and audited
/// when its state is met or changes, and a repeat of the same state is quiet
/// within the window — recognised by its stable class, so words that change
/// every pass (an error's text) do not make it a new state; a different
/// refusal with the same code is never silenced by it, a deferral writes
/// nothing, and a retirement clears the record.
#[tokio::test]
async fn auto_retire_reports_each_distinct_state() {
    use crate::operations::did_webvh::key_roles_auto_retire::{ReportClass, report};
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    let s = schedule(&h.state.keys_ks, &old).await.unwrap().unwrap();
    let config = h.state.config.read().await.clone();
    let deps =
        AppendDeps::from_app_state(&h.state, &config, h.state.did_resolver.as_ref().unwrap());
    let refused = |reason: &str| AutoRetired::Refused {
        code: "taskFailed".into(),
        reason: reason.into(),
    };
    let rows = || auto_retire_rows(&h, &old);

    report(
        &deps,
        &s,
        &refused("store error at 12:00:01"),
        ReportClass::Store,
    )
    .await;
    assert_eq!(rows().await.len(), 1);
    report(
        &deps,
        &s,
        &refused("store error at 12:01:01"),
        ReportClass::Store,
    )
    .await;
    assert_eq!(
        rows().await.len(),
        1,
        "the same state, within the window, whatever its words"
    );
    report(
        &deps,
        &s,
        &AutoRetired::Deferred("waits".into()),
        ReportClass::Deferred,
    )
    .await;
    assert_eq!(rows().await.len(), 1, "a deferral writes nothing");
    // #3278 review, S1: an operation's error is classed by its variant, so a
    // store error never silences a later conflict (a shared secret) or fault,
    // though all answer `taskFailed`. A due-row mismatch has its own class,
    // never shared with a store backend reporting `Internal` (#3281 review,
    // L1); an error of no store is not a store error.
    for e in [
        AppError::Conflict("another role key holds the secret".into()),
        AppError::Internal("a preview named no plan".into()),
        AppError::NotFound("gone".into()),
    ] {
        let before = rows().await.len();
        report(&deps, &s, &refused(&e.to_string()), ReportClass::of(&e)).await;
        assert_eq!(rows().await.len(), before + 1, "{e}");
    }
    assert!(matches!(
        ReportClass::of(&AppError::NotFound("gone".into())),
        ReportClass::Other
    ));
    let before = rows().await.len();
    report(
        &deps,
        &s,
        &refused("not a predecessor due for retirement"),
        ReportClass::NotDue,
    )
    .await;
    assert_eq!(rows().await.len(), before + 1, "notDue");
    report(&deps, &s, &refused("b"), ReportClass::OwnIdentity).await;
    assert_eq!(rows().await.len(), 6, "same code, another refusal");
    let withheld = AutoRetired::Withheld {
        code: "permissionDenied".into(),
        reason: "w".into(),
    };
    report(&deps, &s, &withheld, ReportClass::NoAclEntry).await;
    report(&deps, &s, &withheld, ReportClass::NoAclEntry).await;
    assert_eq!(rows().await.len(), 7);
    report(
        &deps,
        &s,
        &AutoRetired::Applied {
            version_id: "v".into(),
        },
        ReportClass::Applied,
    )
    .await;
    report(&deps, &s, &refused("b"), ReportClass::OwnIdentity).await;
    assert_eq!(rows().await.len(), 9, "cleared by the retirement");
}

/// #3275 review, S1: the rotation's step-up says, in words, what becomes of
/// the replaced key at the end of the overlap — retired by this VTA itself
/// with `autoRetire` (absent reads as true), left for a request without — so
/// the scheduled retirement's skipped step-up was shown to the approver.
#[tokio::test]
async fn the_rotation_step_up_states_auto_retire_and_overlap_until() {
    // A DID and a version id as long as real ones: the words must fit
    // `approve-request`'s 500 characters.
    let did = "did:webvh:QmWLSf3dJk5gtJsLPdsvdpN7BRFUCXVu49PeZs5rX39UHE:vtc.example.com:people";
    let reason = |payload: Value| {
        let r = crate::trust_tasks::dids_keys_rotate::step_up_reason(
            &doc_with("did:key:z6MkCaller", ROTATE, payload),
            "12-QmWLSf3dJk5gtJsLPdsvdpN7BRFUCXVu49PeZs5rX39UHE",
        );
        assert!(
            r.chars().count() <= 500,
            "{} characters: {r}",
            r.chars().count()
        );
        r
    };
    let r = reason(json!({ "did": did, "role": "attestation" }));
    assert!(r.contains("retires the old key itself"), "{r}");
    assert!(r.contains("24 hours after the switch"), "{r}");
    let r = reason(json!({
        "did": did,
        "role": "attestation",
        "overlapUntil": "2027-01-01T00:00:00Z",
    }));
    assert!(r.contains("2027-01-01T00:00:00Z"), "{r}");
    // #3275 re-review, N1: publication can move the switch, and with it the
    // effective end of the overlap.
    assert!(r.contains("just after the switch if that is later"), "{r}");
    assert!(r.contains("autoRetire"), "{r}");
    // N2: no step-up, but never past the authority and policy then.
    assert!(r.contains("unless your access or its policy"), "{r}");
    let r = reason(json!({
        "did": did,
        "role": "messaging",
        "autoRetire": false,
        "overlapUntil": "2027-01-01T00:00:00Z",
    }));
    assert!(r.contains("retired by request"), "{r}");
    assert!(!r.contains("retires the old key itself"), "{r}");
}

/// #3275 re-review, L-b, and #3278 review, L1: a scheduled apply whose plan
/// is there but not its initiator's — which no pass makes — is refused
/// `previewStale`; one whose plan is gone (superseded and swept between the
/// pass reading it and claiming it) is waited out, and the next pass plans
/// again.
#[tokio::test]
async fn a_scheduled_apply_of_an_unknown_plan_is_refused_not_waited_out() {
    use crate::operations::did_webvh::key_roles_auto_retire::request_for;
    use crate::operations::did_webvh::key_roles_retire::{KeyRoleRetireError, retire_scheduled};
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (old, _, _) = rotated_past_overlap(&h, &sa, &did, "operational", None).await;
    let s = schedule(&h.state.keys_ks, &old).await.unwrap().unwrap();
    let mut raw = request_for(&s);
    raw["previewId"] = json!("pv-no-such-plan-0000000000");
    let config = h.state.config.read().await.clone();
    let deps =
        AppendDeps::from_app_state(&h.state, &config, h.state.did_resolver.as_ref().unwrap());
    let (outcome, _) =
        retire_scheduled(&deps, DidStores::from_state(&h.state), &sa.auth, &raw).await;
    assert!(
        matches!(&outcome, Err(KeyRoleRetireError::Wait(_))),
        "gone: {outcome:?}"
    );

    // Another caller's plan for the same retirement.
    let other = Caller::other_super_admin();
    let mut theirs = request_for(&s);
    theirs.as_object_mut().unwrap().remove("rotationId");
    let b = call_retire(&h, &other, RETIRE, theirs).await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    assert!(preview_id.is_string(), "{b}");
    raw["previewId"] = preview_id;
    let (outcome, _) =
        retire_scheduled(&deps, DidStores::from_state(&h.state), &sa.auth, &raw).await;
    assert!(
        matches!(&outcome, Err(KeyRoleRetireError::Refused { code, .. }) if *code == "vta/dids:previewStale"),
        "not the initiator's: {outcome:?}"
    );
}

/// #3278 review, M1: every step-up reason of the key-roles family fits
/// `approve-request/0.6`'s 500 characters, whatever the DID (one near the
/// 1000-byte resolver limit), the version id or the `overlapUntil` (with
/// fractional seconds and an offset) — and the rotation's `autoRetire` clause,
/// which the scheduled retirement's skipped step-up rests on, survives.
#[tokio::test]
async fn every_key_roles_step_up_reason_fits_approve_request() {
    use vta_key_roles::plan::{Plan, PlanDraft, PlanSubject};
    let did = format!(
        "did:webvh:QmWLSf3dJk5gtJsLPdsvdpN7BRFUCXVu49PeZs5rX39UHE:{}:people",
        "communities.example.org:".repeat(38)
    );
    assert!(did.len() > 900 && did.len() < 1000, "{}", did.len());
    let base = "999-QmWLSf3dJk5gtJsLPdsvdpN7BRFUCXVu49PeZs5rX39UHE";
    let until = "2027-01-01T00:00:00.123456789+05:30";
    let fits = |r: String| {
        assert!(
            r.chars().count() <= 500,
            "{} characters: {r}",
            r.chars().count()
        );
        r
    };
    let doc = |payload: Value| doc_with("did:key:z6MkCaller", ROTATE, payload);
    let rotate = |payload: Value| {
        fits(crate::trust_tasks::dids_keys_rotate::step_up_reason(
            &doc(payload),
            base,
        ))
    };
    for role in ["attestation", "operational", "messaging"] {
        let r = rotate(json!({ "did": did, "role": role, "overlapUntil": until }));
        assert!(r.contains("(autoRetire)"), "{r}");
        assert!(r.contains("unless your access or its policy"), "{r}");
        let r = rotate(json!({
            "did": did, "role": role, "overlapUntil": until, "autoRetire": false,
        }));
        assert!(r.contains("(autoRetire: false)"), "{r}");
    }
    rotate(json!({ "did": did, "role": "update" }));
    // A short DID keeps every word.
    let r = rotate(json!({
        "did": "did:webvh:QmScid:vtc.example", "role": "operational", "overlapUntil": until,
    }));
    assert!(r.contains(base) && r.contains(until), "{r}");

    let plan = |op: &str| {
        Plan::new(
            PlanDraft {
                type_uri: RETIRE.into(),
                subject: PlanSubject::Identity { did: did.clone() },
                caller: "did:key:z6MkCaller".into(),
                roles: vec![IdentityKeyRole::Attestation],
                assurance_level: vta_sdk::key_assurance::KeyAssuranceLevel::RoleSeparated,
                request_digest: "d".into(),
                base_version_id: Some(base.into()),
                identity_keys: vec![],
                preview: json!({
                    "document": { "id": did },
                    "changes": [{
                        "op": op,
                        "role": "attestation",
                        "verificationMethod": format!("{did}#z6MkOldKeyFragment"),
                    }],
                }),
                pending_keys: vec![],
            },
            "pv_0123456789abcdef".into(),
            0,
            60,
        )
    };
    fits(crate::trust_tasks::dids_keys_retire::step_up_reason(
        &plan("retireKey"),
        &did,
        base,
    ));
    fits(crate::trust_tasks::dids_create::step_up_reason(&plan(
        "addKey",
    )));
    let payload = json!({ "did": did, "role": "operational", "keyType": "ed25519" });
    fits(crate::trust_tasks::dids_keys_add::step_up_reason(
        &doc(payload.clone()),
        base,
    ));
    fits(crate::trust_tasks::dids_update::step_up_reason(
        &doc(payload.clone()),
        base,
    ));
    fits(crate::trust_tasks::dids_upgrade::step_up_reason(
        &doc(payload),
        base,
    ));
}

/// #3275 re-review N4, #3278 review L2: a raise whose mark is refused, and
/// whose earlier attempt's marks then cannot be cleared, is still set aside
/// — its level-1 admission is spent, so it is never applied again — and the
/// marks stay, keeping their keys refused, until the reconciler resolves them
/// (fail closed).
#[tokio::test]
async fn a_raise_whose_marks_cannot_be_cleared_is_set_aside_and_fails_closed() {
    use crate::operations::dids::role_keys::{RetirementMark, retirement_pending};
    use crate::operations::key_custody::test_hooks;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    let (own_id, _) = first_key(&h, &did).await;
    let call = |p: Value| {
        let h = &h;
        let sa = &sa;
        async move {
            body(
                &crate::trust_tasks::dids_upgrade::handle_upgrade(
                    &h.state,
                    &sa.auth,
                    doc_with(&sa.auth.did, UPGRADE, p),
                )
                .await,
            )
        }
    };
    let payload = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });
    let b = call(payload.clone()).await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut apply = payload;
    apply["previewId"] = json!(preview_id);
    let held = call(apply.clone()).await;
    h.approve(&sa, &held).await;
    // An earlier attempt of this plan died after marking the level-1 key.
    let log_did = h.head(&did).await.record.did.clone();
    h.state
        .keys_ks
        .insert(
            format!("retire_pending:{own_id}"),
            &RetirementMark {
                preview_id: preview_id.clone(),
                did: log_did,
                marked_at: Some(affinidi_time::unix_seconds(crate::clock::now())),
                also: Vec::new(),
            },
        )
        .await
        .unwrap();
    test_hooks::fail("mark-retirements", &preview_id);
    test_hooks::fail("clear-retirements", &preview_id);
    let version = h.head(&did).await.version_id;
    let b = call(apply.clone()).await;
    assert_eq!(code(&b), "internalError", "{b}");
    assert_eq!(h.head(&did).await.version_id, version, "nothing published");
    let plan = h.plans().get(&preview_id).await.unwrap().expect("kept");
    assert!(
        matches!(plan.state, vta_key_roles::plan::PlanState::Aborted { .. }),
        "set aside: {:?}",
        plan.state
    );
    assert!(
        retirement_pending(&h.state.keys_ks, &own_id).await.unwrap(),
        "the mark stays: the key stays refused"
    );
    assert!(!in_force(&h, &own_id).await);
    let b = call(apply).await;
    assert_eq!(
        code(&b),
        "vta/dids:previewStale",
        "never applied again: {b}"
    );
}

/// An `mlkem1024` `messaging` key `keys/add/1.4` added to `did`, beside its
/// X25519 key.
pub(super) async fn added_ml_kem(h: &H, sa: &Caller, did: &str) -> String {
    let (_, applied) = h
        .through(
            sa,
            json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" }),
            |p| async move {
                body(
                    &crate::trust_tasks::dids_keys_add::handle_keys_add(
                        &h.state,
                        &sa.auth,
                        doc_with(&sa.auth.did, ADD_1_4, p),
                    )
                    .await,
                )
            },
        )
        .await;
    applied["keys"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string()
}

/// CONVENTIONS 0.4 §14 item 6: retire 1.2 cannot name an ML-KEM key and
/// refuses one `vta/dids:unsupportedKeyType`; retire 1.3 retires it — out of
/// `keyAgreement`, `keyRoles` and `verificationMethod`, its record retired.
#[tokio::test]
async fn an_ml_kem_1024_key_is_retired_by_1_3_and_refused_by_1_2() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let key = added_ml_kem(&h, &sa, &did).await;
    let payload = json!({ "did": did, "verificationMethod": key, "dryRun": true });
    for older in [RETIRE_1_1, RETIRE] {
        let b = call_retire(&h, &sa, older, payload.clone()).await;
        assert_eq!(code(&b), "vta/dids:unsupportedKeyType", "{older}: {b}");
    }
    let b = call_retire(&h, &sa, RETIRE_1_3, payload).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert_eq!(b["payload"]["keys"][0]["keyType"], "mlkem1024", "{b}");
    let document = &b["payload"]["preview"]["document"];
    assert!(
        !document
            .to_string()
            .contains(key.split_once('#').unwrap().1),
        "{document}"
    );

    let (_, applied) = h
        .through(&sa, json!({ "did": did, "verificationMethod": key }), |p| {
            call_retire(&h, &sa, RETIRE_1_3, p)
        })
        .await;
    assert_eq!(applied["keys"][0]["state"], "retired", "{applied}");
    let after = h.head(&did).await.document;
    assert!(!role_ids(&after, "messaging").contains(&key));
    assert!(!after.to_string().contains(key.split_once('#').unwrap().1));
    assert!(!in_force(&h, &key).await);
}

/// A level-2 identity that advertises `service`, and its X25519 `messaging` key.
async fn with_service(h: &H, sa: &Caller, service: Value) -> (String, String) {
    let did = h.level_one().await;
    let mut document = h.head(&did).await.document;
    let mut service = service;
    service["id"] = json!(format!("{did}#transport"));
    document["service"] = json!([service]);
    let b = body(
        &crate::trust_tasks::webvh::handle_dids_update(
            &h.state,
            &sa.auth,
            doc_with(
                &sa.auth.did,
                vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_5,
                json!({ "did": did, "document": document }),
            ),
        )
        .await,
    );
    assert!(b["payload"]["code"].is_null(), "{b}");
    h.raise(sa, &did).await;
    let x25519 = role_ids(&h.head(&did).await.document, "messaging");
    assert_eq!(x25519.len(), 1, "{x25519:?}");
    (did, x25519[0].clone())
}

/// `vta/dids/_shared/0.7` CONVENTIONS §22.6: a role that keeps a key is not
/// enough. The ML-KEM-1024 key left beside the last X25519 key serves neither
/// plain `didcomm/v2` nor TSP, so retiring the X25519 key is refused while the
/// document advertises one of them, and nothing changes.
#[tokio::test]
async fn retiring_the_last_key_a_service_needs_is_refused() {
    let tsp = json!({ "type": "TSPTransport", "serviceEndpoint": "https://m.example" });
    for service in [didcomm_service(), tsp] {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let (did, x25519) = with_service(&h, &sa, service).await;
        added_ml_kem(&h, &sa, &did).await;
        let before = h.head(&did).await;

        let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": x25519 })).await;
        assert_eq!(code(&b), "taskFailed", "{b}");
        let text = b.to_string();
        assert!(text.contains("vta/dids:capabilityStranded"), "{b}");
        assert!(text.contains(&format!("{did}#transport")), "{b}");
        assert_eq!(h.head(&did).await.version_id, before.version_id);
        assert!(in_force(&h, &x25519).await);
    }
}

/// The same retirement is free once nothing advertised needs the key: another
/// service needs none of the role's.
#[tokio::test]
async fn retiring_the_last_x25519_key_no_service_needs_is_not_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let site = json!({ "type": "LinkedDomains", "serviceEndpoint": "https://vtc.example/" });
    let (did, x25519) = with_service(&h, &sa, site).await;
    added_ml_kem(&h, &sa, &did).await;
    let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": x25519 })).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
}

/// A rotation whose successor cannot serve the service its predecessor serves
/// is refused before anything is minted; one that keeps the algorithm is not,
/// and its predecessor is then retired at the overlap's end.
#[tokio::test]
async fn a_rotation_away_from_the_algorithm_a_service_needs_is_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, x25519) = with_service(&h, &sa, didcomm_service()).await;
    let keys = h.state.keys_ks.prefix_keys("").await.unwrap().len();
    let b = dry_rotate(&h, &sa, &did, &x25519, Some("mlkem1024")).await;
    assert_eq!(code(&b), "taskFailed", "{b}");
    let text = b.to_string();
    assert!(text.contains("vta/dids:capabilityStranded"), "{b}");
    assert_eq!(h.state.keys_ks.prefix_keys("").await.unwrap().len(), keys);

    let (old, new, _) = rotated_past_overlap(&h, &sa, &did, "messaging", None).await;
    let done = auto_retire_pass(&h).await;
    assert!(matches!(done[0].1, AutoRetired::Applied { .. }), "{done:?}");
    let left = role_ids(&h.head(&did).await.document, "messaging");
    assert!(left.contains(&new) && !left.contains(&old), "{left:?}");
}

fn didcomm_service() -> Value {
    json!({
        "type": "DIDCommMessaging",
        "serviceEndpoint": [{ "uri": "https://m.example", "accept": ["didcomm/v2"] }],
    })
}

/// The dry run of a rotation of `old` to `key_type`.
async fn dry_rotate(h: &H, sa: &Caller, did: &str, old: &str, key_type: Option<&str>) -> Value {
    let mut payload = json!({
        "did": did, "role": "messaging", "replace": [old], "dryRun": true,
    });
    if let Some(t) = key_type {
        payload["keyType"] = json!(t);
    }
    h.call(
        sa,
        vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3,
        payload,
    )
    .await
}

/// Rotate `old` to an ML-KEM-1024 key; its successor and the rotation.
async fn rotated_to_ml_kem(h: &H, sa: &Caller, did: &str, old: &str) -> (String, Value) {
    let (_, rotated) = h
        .rotate(
            sa,
            vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3,
            json!({
                "did": did, "role": "messaging", "replace": [old], "keyType": "mlkem1024",
            }),
        )
        .await;
    let rotation = rotated["rotation"].clone();
    let new = rotation["successors"][0].as_str().unwrap().to_string();
    (new, rotation)
}

/// Before a rotation switches, the key it replaces does not count as staying:
/// with one X25519 key on its way to ML-KEM-1024, the other is the last one
/// the service will have. Aborting the rotation gives the first one back.
#[tokio::test]
async fn a_key_being_rotated_away_does_not_count_as_staying() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, first) = with_service(&h, &sa, didcomm_service()).await;
    let added = h
        .add(
            &sa,
            json!({ "did": did, "role": "messaging", "keyType": "x25519" }),
        )
        .await;
    let second = added["keys"][0]["verificationMethod"].as_str().unwrap();
    let (successor, _) = rotated_to_ml_kem(&h, &sa, &did, &first).await;

    let b = dry(&h, &sa, json!({ "did": did, "verificationMethod": second })).await;
    assert!(b.to_string().contains("vta/dids:capabilityStranded"), "{b}");
    let abort = json!({ "did": did, "verificationMethod": successor, "dryRun": true });
    let b = call_retire(&h, &sa, RETIRE_1_3, abort).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
}

/// Aborting a rotation of the only key a service needs leaves that key, so it
/// is not refused.
#[tokio::test]
async fn aborting_a_rotation_of_the_last_key_a_service_needs_is_not_refused() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, only) = with_service(&h, &sa, didcomm_service()).await;
    added_ml_kem(&h, &sa, &did).await;
    let (_, rotated) = h
        .rotate(
            &sa,
            vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3,
            json!({ "did": did, "role": "messaging", "replace": [only] }),
        )
        .await;
    let successor = &rotated["rotation"]["successors"][0];
    let b = dry(
        &h,
        &sa,
        json!({ "did": did, "verificationMethod": successor }),
    )
    .await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
}

/// `did` with a DIDComm and a TSP service added to its document, and the
/// overlap of `rotation`, begun before, ended.
async fn with_transports_past_overlap(h: &H, sa: &Caller, did: &str, rotation: &Value) {
    let mut document = h.head(did).await.document;
    let mut services = document["service"].as_array().cloned().unwrap_or_default();
    let mut didcomm = didcomm_service();
    didcomm["id"] = json!(format!("{did}#didcomm"));
    services.push(didcomm);
    services.push(json!({
        "id": format!("{did}#tsp"), "type": "TSPTransport",
        "serviceEndpoint": "https://m.example",
    }));
    document["service"] = json!(services);
    h.through(
        sa,
        json!({ "did": did, "document": document }),
        |p| async move {
            let doc = doc_with(
                &sa.auth.did,
                vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_2,
                p,
            );
            body(&crate::trust_tasks::dids_update::handle_update(&h.state, &sa.auth, doc).await)
        },
    )
    .await;
    let overlap_until = rfc3339_secs(&rotation["overlapUntil"]);
    h.advance(
        rotation["rotationId"].as_str().unwrap(),
        overlap_until - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
}

/// Judged for each service: DIDComm has no key in use already, and a change
/// that takes the last one from TSP is refused all the same, naming TSP.
#[tokio::test]
async fn a_service_that_lacks_a_key_does_not_hide_one_that_loses_its_last() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    let (h_ref, sa_ref) = (&h, &sa);
    h.through(
        &sa,
        json!({
            "did": did, "toLevel": 2, "previousKeys": "retire", "layout": [
                { "role": "operational", "algorithms": ["ed25519"] },
                { "role": "messaging", "algorithms": ["x25519", "mlkem768x25519"] },
            ],
        }),
        |p| async move {
            let doc = doc_with(
                &sa_ref.auth.did,
                vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5,
                p,
            );
            body(
                &crate::trust_tasks::dids_upgrade::handle_upgrade(&h_ref.state, &sa_ref.auth, doc)
                    .await,
            )
        },
    )
    .await;
    let document = h.head(&did).await.document;
    let of_type = |t: KeyType| {
        vta_key_roles::rotate::role_keys(&document, IdentityKeyRole::Messaging)
            .unwrap()
            .into_iter()
            .find(|k| k.key_type == t)
            .unwrap()
            .verification_method
    };
    let (x25519, hybrid) = (of_type(KeyType::X25519), of_type(KeyType::Mlkem768x25519));
    let (_, rotation) = rotated_to_ml_kem(&h, &sa, &did, &x25519).await;
    with_transports_past_overlap(&h, &sa, &did, &rotation).await;

    let retired = call_retire(
        &h,
        &sa,
        vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5,
        json!({ "did": did, "verificationMethod": hybrid, "dryRun": true }),
    )
    .await;
    let rotated = h
        .call(
            &sa,
            vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6,
            json!({
                "did": did, "role": "messaging", "replace": [hybrid],
                "keyType": "mlkem1024", "dryRun": true,
            }),
        )
        .await;
    for b in [retired, rotated] {
        let text = b.to_string();
        assert!(text.contains("vta/dids:capabilityStranded"), "{b}");
        assert!(text.contains(&format!("the service {did}#tsp")), "{b}");
    }
}

/// A service added after the rotation's preview: the automatic retirement is
/// refused and the key stays listed, used for nothing. Changes that are not
/// the cause go on, and an added X25519 key lets the next pass retire it.
#[tokio::test]
async fn a_service_added_during_a_rotation_keeps_its_last_key_listed() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let site = json!({ "type": "LinkedDomains", "serviceEndpoint": "https://vtc.example/" });
    let (did, old) = with_service(&h, &sa, site).await;
    let (ml_kem, rotation) = rotated_to_ml_kem(&h, &sa, &did, &old).await;

    with_transports_past_overlap(&h, &sa, &did, &rotation).await;
    let done = auto_retire_pass(&h).await;
    let AutoRetired::Refused { reason, .. } = &done[0].1 else {
        panic!("{done:?}");
    };
    assert!(reason.contains("vta/dids:capabilityStranded"), "{reason}");
    assert!(role_ids(&h.head(&did).await.document, "messaging").contains(&old));
    assert!(!in_force(&h, &old).await);

    // Neither of these takes a key from the service.
    let b = dry_rotate(&h, &sa, &did, &ml_kem, None).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    let other = added_ml_kem(&h, &sa, &did).await;
    let one_of_two = json!({ "did": did, "verificationMethod": other, "dryRun": true });
    let b = call_retire(&h, &sa, RETIRE_1_3, one_of_two).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");

    h.add(
        &sa,
        json!({ "did": did, "role": "messaging", "keyType": "x25519" }),
    )
    .await;
    let done = auto_retire_pass(&h).await;
    assert!(matches!(done[0].1, AutoRetired::Applied { .. }), "{done:?}");
    assert!(!role_ids(&h.head(&did).await.document, "messaging").contains(&old));
}

/// Rotate 1.3 no longer refuses `autoRetire: false` for an ML-KEM rotation:
/// the predecessor it keeps is completed by a retire 1.3 request.
#[tokio::test]
async fn an_ml_kem_rotation_kept_with_auto_retire_false_is_completed_by_retire_1_3() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let old = added_ml_kem(&h, &sa, &did).await;
    let (_, rotated) = h
        .rotate(
            &sa,
            vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3,
            json!({ "did": did, "role": "messaging", "replace": [old], "autoRetire": false }),
        )
        .await;
    let rotation = &rotated["rotation"];
    let rotation_id = rotation["rotationId"].as_str().unwrap().to_string();
    let switch = rfc3339_secs(&rotation["activatesAt"]);
    h.advance(
        &rotation_id,
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
    let (_, applied) = h
        .through(
            &sa,
            json!({ "did": did, "verificationMethod": old, "rotationId": rotation_id }),
            |p| call_retire(&h, &sa, RETIRE_1_3, p),
        )
        .await;
    assert_eq!(applied["rotation"]["state"], "completed", "{applied}");
    assert!(!role_ids(&h.head(&did).await.document, "messaging").contains(&old));
}

/// `autoRetire` of an ML-KEM predecessor: the VTA's own retirement names it
/// (no wire version is involved), so the overlap's end retires it.
#[tokio::test]
async fn auto_retire_retires_an_ml_kem_predecessor() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let old = added_ml_kem(&h, &sa, &did).await;
    let (_, rotated) = h
        .rotate(
            &sa,
            vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3,
            json!({ "did": did, "role": "messaging", "replace": [old] }),
        )
        .await;
    let rotation = &rotated["rotation"];
    let rotation_id = rotation["rotationId"].as_str().unwrap().to_string();
    let overlap_until = rfc3339_secs(&rotation["overlapUntil"]);
    h.advance(
        &rotation_id,
        overlap_until - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
    let done = auto_retire_pass(&h).await;
    assert_eq!(done.len(), 1, "{done:?}");
    assert!(matches!(done[0].1, AutoRetired::Applied { .. }), "{done:?}");
    assert!(!role_ids(&h.head(&did).await.document, "messaging").contains(&old));
}

// ── Step 10f: the rotation's durable record ─────────────────────────────

/// `keys/list` with its history, as `caller`.
pub(super) async fn listed_history(h: &H, caller: &Caller, did: &str) -> Value {
    body(
        &crate::trust_tasks::dids_keys::handle_keys_list(
            &h.state,
            &caller.auth,
            doc_with(
                &caller.auth.did,
                vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_1,
                json!({ "did": did, "includeHistory": true }),
            ),
        )
        .await,
    )["payload"]
        .clone()
}

/// The history's records of `role`.
pub(super) fn of_role(listed: &Value, role: &str) -> Vec<Value> {
    listed["rotations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["role"] == role)
        .cloned()
        .collect()
}

/// Step 10f: the rotation's record is written at its activation — its sides
/// paired, its start exact — and closed by the retirement of its predecessor
/// with that entry's version and time; `keys/list` then states the ended
/// rotation as one record (custody), the retirement not beside it. With the
/// record gone (a VTA from before step 10f) the history's two records come
/// back: the fallback.
#[tokio::test]
async fn step_10f_retiring_the_predecessor_closes_the_rotations_record() {
    use vta_key_roles::rotation_record::EndCause;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let old = role_ids(&h.head(&did).await.document, "attestation")[0].clone();
    let before = affinidi_time::unix_seconds(crate::clock::now());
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

    let rec = h
        .rotation_record(&did, &rotation_id)
        .await
        .expect("written");
    assert_eq!(rec.predecessors, vec![old.clone()]);
    assert_eq!(rec.successors, vec![new.clone()]);
    assert_eq!(
        rec.started_in_version_id,
        rotation["startedInVersionId"].as_str().unwrap()
    );
    assert!(
        rec.started_at.unwrap() >= before - 1
            && rec.started_at.unwrap() <= affinidi_time::unix_seconds(crate::clock::now())
    );
    assert_eq!(rec.switch_at, rfc3339_secs(&rotation["activatesAt"]));
    assert_eq!(rec.initiated_by.as_deref(), Some(sa.auth.did.as_str()));
    assert!(rec.ended.is_none(), "open while it runs");

    let switch = rfc3339_secs(&rotation["activatesAt"]);
    h.advance(
        &rotation_id,
        switch - affinidi_time::unix_seconds(crate::clock::now()) + 1,
    )
    .await;
    let (_, applied) = retire(
        &h,
        &sa,
        json!({
            "did": did,
            "verificationMethod": old,
            "role": "attestation",
            "rotationId": rotation_id,
        }),
    )
    .await;
    let ended_in = applied["newVersionId"].as_str().unwrap().to_string();
    let rec = h.rotation_record(&did, &rotation_id).await.unwrap();
    let end = rec.ended.as_ref().expect("closed");
    assert_eq!(end.cause, EndCause::PredecessorsRetired);
    assert_eq!(end.in_version_id.as_deref(), Some(ended_in.as_str()));
    assert_ne!(end.by, rotation_id, "closed by the retirement's plan");
    assert!(end.at >= rec.started_at.unwrap());

    // Custody: one record for the ended rotation, exact, paired.
    let custody = listed_history(&h, &sa, &did).await;
    let records = of_role(&custody, "attestation");
    assert_eq!(records.len(), 1, "{custody:#}");
    let r = &records[0];
    assert_eq!(r["rotationId"], rotation_id.as_str());
    assert_eq!(r["kind"], "planned");
    assert_eq!(r["state"], "completed");
    assert_eq!(r["predecessors"], json!([old]));
    assert_eq!(r["successors"], json!([new]));
    assert_eq!(r["endedInVersionId"], ended_in.as_str());
    assert_eq!(Some(rfc3339_secs(&r["startedAt"])), rec.started_at);
    assert_eq!(rfc3339_secs(&r["endedAt"]), end.at);

    // Public: the history alone, unchanged — an addition and a retirement.
    let reader = Caller {
        sk: SigningKey::from_bytes(&[0x75; 32]),
        auth: auth_as("did:key:z6MkReader", Role::Reader, &[CONTEXT]),
    };
    let public = listed_history(&h, &reader, &did).await;
    assert_eq!(of_role(&public, "attestation").len(), 2, "{public:#}");
    assert!(!public["rotations"].to_string().contains("startedAt"));

    // The fallback: no record, no row left — the history's two records.
    h.state
        .keys_ks
        .remove(crate::operations::dids::role_keys::rotation_record_key(
            &did,
            &rotation_id,
        ))
        .await
        .unwrap();
    let custody = listed_history(&h, &sa, &did).await;
    let records = of_role(&custody, "attestation");
    assert_eq!(records.len(), 2, "{custody:#}");
    assert!(
        records
            .iter()
            .all(|r| r["rotationId"] != rotation_id.as_str())
    );
}

/// Step 10f, CONVENTIONS §10.2: retiring the successor before the switch
/// closes the record as an abort; `keys/list` states it `aborted`, exactly,
/// as one record.
#[tokio::test]
async fn step_10f_an_abort_closes_the_rotations_record() {
    use vta_key_roles::rotation_record::EndCause;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation_id = rotated["rotation"]["rotationId"]
        .as_str()
        .unwrap()
        .to_string();
    let new = rotated["rotation"]["successors"][0]
        .as_str()
        .unwrap()
        .to_string();
    let (_, applied) = retire(
        &h,
        &sa,
        json!({ "did": did, "verificationMethod": new, "role": "operational" }),
    )
    .await;
    let rec = h.rotation_record(&did, &rotation_id).await.unwrap();
    let end = rec.ended.as_ref().expect("closed");
    assert_eq!(end.cause, EndCause::SuccessorRetired);
    assert_eq!(
        end.in_version_id.as_deref(),
        applied["newVersionId"].as_str()
    );

    let custody = listed_history(&h, &sa, &did).await;
    let records = of_role(&custody, "operational");
    assert_eq!(records.len(), 1, "{custody:#}");
    assert_eq!(records[0]["state"], "aborted");
    assert_eq!(rfc3339_secs(&records[0]["endedAt"]), end.at);
    assert_eq!(records[0]["endedInVersionId"], applied["newVersionId"]);
}

/// Step 10f: the VTA's own retirement at `overlapUntil` closes the record,
/// recognised as such; `keys/list` states the rotation `completed` at
/// `overlapUntil`, the retirement entry named.
#[tokio::test]
async fn step_10f_auto_retire_closes_the_rotations_record() {
    use vta_key_roles::rotation_record::EndCause;
    let h = H::new().await;
    let sa = Caller::super_admin();
    grant(&h, &sa, Role::Admin, &[]).await;
    let (did, _) = h.create(&sa).await;
    let (_, _, rotation_id) = rotated_past_overlap(&h, &sa, &did, "attestation", None).await;
    let done = auto_retire_pass(&h).await;
    let AutoRetired::Applied { version_id } = &done[0].1 else {
        panic!("{done:?}");
    };
    let rec = h.rotation_record(&did, &rotation_id).await.unwrap();
    let end = rec.ended.as_ref().expect("closed");
    assert_eq!(end.cause, EndCause::PredecessorsAutoRetired);
    assert_eq!(end.in_version_id.as_deref(), Some(version_id.as_str()));

    let custody = listed_history(&h, &sa, &did).await;
    let records = of_role(&custody, "attestation");
    assert_eq!(records.len(), 1, "{custody:#}");
    assert_eq!(records[0]["state"], "completed");
    assert_eq!(records[0]["endedInVersionId"], version_id.as_str());
    assert_eq!(rfc3339_secs(&records[0]["endedAt"]), rec.overlap_until);
}

/// Step 10f: the record is history, and the backup carries it — a row of the
/// backed-up `keys` keyspace, exported as it is stored.
#[tokio::test]
async fn step_10f_the_rotation_record_is_in_the_backup() {
    use base64::Engine;
    use vta_sdk::protocols::backup_management::types::BackupEnvironment;
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let (_, rotated) = h
        .rotate(&sa, ROTATE, json!({ "did": did, "role": "operational" }))
        .await;
    let rotation_id = rotated["rotation"]["rotationId"].as_str().unwrap();
    let row = crate::operations::dids::role_keys::rotation_record_key(&did, rotation_id);
    let stored = h.state.keys_ks.get_raw(row.clone()).await.unwrap().unwrap();
    assert!(!vta_keyspaces::is_environment_bound(
        vta_keyspaces::KEYS,
        row.as_bytes()
    ));

    let access = h.state.backup_access();
    let config = access.config.read().await.clone();
    let password = "rotation-record-backup";
    let envelope = vta_backup::ops::export_backup(
        &vta_backup::BackupTarget {
            store: access.store,
            environment: if access.store.is_sealed() {
                BackupEnvironment::Hardened
            } else {
                BackupEnvironment::Plain
            },
        },
        access.seed_store,
        &config,
        &crate::test_support::super_admin_claims(),
        password,
        false,
    )
    .await
    .unwrap();
    let payload = vta_backup::ops::decrypt_backup(&envelope, password).unwrap();
    let keys = payload
        .keyspaces
        .iter()
        .find(|k| k.name == vta_keyspaces::KEYS)
        .unwrap();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let carried = keys
        .rows
        .iter()
        .find(|(k, _)| b64.decode(k).unwrap() == row.as_bytes())
        .expect("the record is exported");
    assert_eq!(b64.decode(&carried.1).unwrap(), stored.to_vec());
}

// ── The decryption hold (VTI-KEY-236; retire 1.5 Conformance item 4) ────

/// `vta/dids/keys/retire/1.5` *Conformance* item 4, VTI-KEY-236: a
/// `messaging` key a holder of record holds is reported `retiring`, not
/// `retired`, by the retirement that removes it, and by `keys/list` until its
/// recorded `holdUntil` (stated as its `retireAfter`) — then `retired`.
#[tokio::test]
async fn vti_key_236_a_held_messaging_key_is_reported_retiring_until_hold_until() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    // A second X25519 `messaging` key, so the role keeps one.
    let (hr, sr) = (&h, &sa);
    let (_, added) = h
        .through(
            &sa,
            json!({ "did": did, "role": "messaging", "keyType": "x25519" }),
            |p| async move {
                let (h, sa) = (hr, sr);
                body(
                    &crate::trust_tasks::dids_keys_add::handle_keys_add(
                        &h.state,
                        &sa.auth,
                        doc_with(&sa.auth.did, ADD_1_4, p),
                    )
                    .await,
                )
            },
        )
        .await;
    let key = added["keys"][0]["verificationMethod"]
        .as_str()
        .unwrap_or_else(|| panic!("{added}"))
        .to_string();
    // A holder of record of the identity, before the change is published.
    h.state
        .acl_ks
        .insert(
            format!(
                "{}entry-holder\0{did}",
                vti_common::acl::SECRETS_HOLDER_PREFIX
            ),
            &vti_common::acl::SecretsHolder::new("entry-holder", "did:key:z6MkHolder", did.clone()),
        )
        .await
        .unwrap();
    let (_, applied) = h
        .through(
            &sa,
            json!({ "did": did, "verificationMethod": key, "acknowledgeHolderBreak": true }),
            |p| {
                call_retire(
                    &h,
                    &sa,
                    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5,
                    p,
                )
            },
        )
        .await;
    assert_eq!(applied["keys"][0]["state"], "retiring", "{applied}");
    assert!(!role_ids(&h.head(&did).await.document, "messaging").contains(&key));
    let hold = crate::operations::dids::role_keys::decryption_hold(&h.state.keys_ks, &key)
        .await
        .unwrap()
        .expect("the hold is recorded");
    assert_eq!(hold.holders, vec!["entry-holder".to_string()]);
    assert_eq!(
        applied["keys"][0]["retireAfter"],
        crate::clock::unix_rfc3339_secs(hold.hold_until),
        "{applied}"
    );

    let listed_key = |listed: &Value| {
        listed["roles"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|r| r["keys"].as_array().unwrap().iter())
            .find(|k| k["verificationMethod"] == key.as_str())
            .cloned()
            .unwrap_or_else(|| panic!("{key} is listed: {listed}"))
    };
    let list = || async {
        body(
            &crate::trust_tasks::dids_keys::handle_keys_list(
                &h.state,
                &sa.auth,
                doc_with(
                    &sa.auth.did,
                    vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_1,
                    json!({ "did": did, "includeEnded": true }),
                ),
            )
            .await,
        )["payload"]
            .clone()
    };
    let listed = listed_key(&list().await);
    assert_eq!(listed["state"], "retiring", "{listed}");
    assert_eq!(
        listed["retireAfter"],
        crate::clock::unix_rfc3339_secs(hold.hold_until),
        "{listed}"
    );

    // Past `holdUntil` the key is `retired` again.
    let mut ended = hold.clone();
    ended.hold_until = crate::clock::now_secs() - 1;
    h.state
        .keys_ks
        .insert(
            format!("{}{key}", crate::operations::dids::role_keys::HOLD_PREFIX),
            &ended,
        )
        .await
        .unwrap();
    assert_eq!(listed_key(&list().await)["state"], "retired");
}
