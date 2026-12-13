//! `vta/dids/keys/revoke/1.1` and `1.2` end to end through the handler, over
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
    let now = chrono::Utc::now().timestamp();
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
        let now = chrono::Utc::now().timestamp();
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
        assert_eq!(
            ops(&preview["preview"]),
            ["revokeKey", "addKey", "rotateUpdateKey", "commitUpdateKey"],
            "past_switch={past_switch}: the rotation's keys never count"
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
            "{past_switch}: a replacement"
        );
    }
}

/// VTI-KEY-182, CONVENTIONS §6.4: a pending rotation never blocks a
/// revocation — awaiting its approval, or being applied — which supersedes it:
/// the superseded plan is set aside, and resending it is `previewStale`.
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
            chrono::Utc::now().timestamp(),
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
    for (_, r) in
        crate::operations::dids::role_keys::bindings_for(&h.state.keys_ks, &after.record.did)
            .await
            .unwrap()
    {
        let r = r.unwrap();
        if exposed.contains(&r.public_key) {
            assert_eq!(r.status, vta_sdk::keys::KeyStatus::Revoked, "{}", r.key_id);
        }
    }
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
    let later = (chrono::Utc::now() + chrono::Duration::days(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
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
    let now = chrono::Utc::now().timestamp();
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
