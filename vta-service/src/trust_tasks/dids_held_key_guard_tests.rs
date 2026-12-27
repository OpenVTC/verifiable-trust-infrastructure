//! The interim held-key guard (VTI-KEY-230, VTI-KEY-231, VTI-KEY-233;
//! `operations::did_webvh::holder_guard`) through the handlers of every
//! break-before-make change it covers: `vta/dids/upgrade`,
//! `vta/dids/keys/retire`, `vta/dids/keys/revoke`, `vta/webvh/dids/update`
//! and `vta/webvh/dids/rotate-keys` (`vta/dids/posture/set` is held in
//! `dids_posture_tests`). For each: the refusal on a held DID, the override
//! accepted where one is allowed, and the override refused on the mediator's
//! DID and for the last key. A child of the rotation tests, whose harness it
//! shares.

use serde_json::{Value, json};

use super::*;
use crate::operations::did_webvh::holder_guard::{self, Evidence, GuardStores};

const RETIRE: &str = "https://trusttasks.org/spec/vta/dids/keys/retire/1.2";
const REVOKE: &str = "https://trusttasks.org/spec/vta/dids/keys/revoke/1.2";
const ROTATE_KEYS: &str = "https://trusttasks.org/spec/vta/webvh/dids/rotate-keys/1.0";
const WEBVH_UPDATE: &str = "https://trusttasks.org/spec/vta/webvh/dids/update/1.0";
const SINCE: &str = "2026-01-01T00:00:00Z";
// `vta/dids/_shared/0.6` §22: the declared codes and the typed member.
const UPGRADE_1_5: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5;
const RETIRE_1_5: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5;
const REVOKE_1_5: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5;
const ROTATE_KEYS_1_1: &str = vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1;
const WEBVH_UPDATE_1_5: &str = vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_5;

fn typed(mut payload: Value) -> Value {
    payload["acknowledgeHolderBreak"] = json!(true);
    payload
}

/// The refusal of a §22 version: the declared code, with `details.holders`
/// (the evidence of each holder) and `details.safeSequence` (§22.5).
#[track_caller]
fn declared(b: &Value, code: &str) {
    assert_eq!(super::code(b), code, "{b}");
    let details = &b["payload"]["details"];
    assert!(
        details["holders"]
            .as_array()
            .is_some_and(|h| !h.is_empty() && h.iter().all(|e| e["kind"].is_string())),
        "{b}"
    );
    assert!(details["safeSequence"].is_string(), "{b}");
    assert!(!message(b).starts_with(&format!("{code}:")), "{b}");
}

fn acknowledged(mut payload: Value) -> Value {
    payload["ext"] = json!({ "org.openvtc.holder-break": { "acknowledge": true } });
    payload
}

fn dry(mut payload: Value) -> Value {
    payload["dryRun"] = json!(true);
    payload
}

fn message(b: &Value) -> String {
    b.pointer("/payload/message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// The refusal is the VTA's existing conflict (`taskFailed`, `details.reason:
/// conflict`, read by the SDK as `VtaError::Conflict`) carrying `code` as the
/// first word of its message.
#[track_caller]
fn refused_with(b: &Value, code: &str) {
    assert_eq!(super::code(b), "taskFailed", "{b}");
    assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
    assert!(message(b).contains(&format!("{code}:")), "{b}");
}

async fn provisioned(h: &H, did: &str) {
    crate::operations::collection::mark_provisioned(&h.state.collection_ks, did)
        .await
        .unwrap();
}

/// Make `did` the mediator this VTA connects through.
async fn transport(h: &H, did: &str) {
    h.state.config.write().await.messaging =
        Some(serde_json::from_value(json!({ "mediator_did": did })).unwrap());
}

async fn holder_breaks(h: &H) -> usize {
    h.audit_text()
        .await
        .matches("did.keys.holder_break")
        .count()
}

async fn call_as(h: &H, caller: &Caller, type_uri: &str, payload: Value) -> Value {
    let doc = doc_with(&caller.auth.did, type_uri, payload);
    let out = match type_uri {
        RETIRE | RETIRE_1_5 => {
            crate::trust_tasks::dids_keys_retire::handle_keys_retire(&h.state, &caller.auth, doc)
                .await
        }
        REVOKE | REVOKE_1_5 => {
            crate::trust_tasks::dids_keys_revoke::handle_keys_revoke(&h.state, &caller.auth, doc)
                .await
        }
        UPGRADE | UPGRADE_1_5 => {
            crate::trust_tasks::dids_upgrade::handle_upgrade(&h.state, &caller.auth, doc).await
        }
        ROTATE_KEYS | ROTATE_KEYS_1_1 => {
            crate::trust_tasks::webvh::handle_dids_rotate_keys(&h.state, &caller.auth, doc).await
        }
        WEBVH_UPDATE | WEBVH_UPDATE_1_5 => {
            crate::trust_tasks::webvh::handle_dids_update(&h.state, &caller.auth, doc).await
        }
        other => panic!("{other}"),
    };
    body(&out)
}

/// An `operational` key `keys/add` added to `did`.
async fn added_operational(h: &H, sa: &Caller, did: &str) -> String {
    h.add(
        sa,
        json!({ "did": did, "role": "operational", "keyType": "ed25519" }),
    )
    .await["keys"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string()
}

/// VTI-KEY-227: the evidence — a provisioning marker, an export marker, an
/// audited export of one of its keys (the releases before the marker), the
/// mediator's DID — and nothing for a DID that never left.
#[tokio::test]
async fn vti_key_227_the_evidence_that_a_did_is_held_elsewhere() {
    let h = H::new().await;
    let stores = |mediator| GuardStores::from_app_state(&h.state, mediator);
    let did = "did:webvh:QmHeld:held.example";
    assert!(
        !holder_guard::holding(stores(None), did, did)
            .await
            .unwrap()
            .is_held()
    );

    vta_webvh::webvh_store::mark_secrets_exported(&h.state.webvh_ks, did, "trust-task")
        .await
        .unwrap();
    provisioned(&h, did).await;
    let held = holder_guard::holding(stores(Some(did)), did, did)
        .await
        .unwrap();
    assert_eq!(
        held.evidence,
        [
            Evidence::Transport,
            Evidence::Provisioned,
            Evidence::SecretsExported("trust-task".into()),
        ]
    );

    let older = "did:webvh:QmOlder:older.example";
    vta_audit::record_with_detail_best_effort(
        &h.state.audit_sink,
        "key.secret_export",
        "did:key:z6MkAdmin",
        Some(&format!("{older}#key-1")),
        "success",
        Some("trust-task"),
        None,
        None,
    )
    .await;
    assert_eq!(
        holder_guard::holding(stores(None), older, older)
            .await
            .unwrap()
            .evidence,
        [Evidence::AuditedExport]
    );
}

/// VTI-KEY-233, VTI-KEY-231: a raise of a held level-1 DID is refused at the
/// preview and at the apply unless acknowledged; acknowledged, it is applied
/// and audited. `previousKeys: revoke` is the last key of every role, and the
/// mediator's DID is refused whatever the acknowledgement.
#[tokio::test]
async fn vti_key_233_a_raise_of_a_held_did_needs_the_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    vta_webvh::webvh_store::mark_secrets_exported(&h.state.webvh_ks, &did, "offline")
        .await
        .unwrap();
    let raise = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });

    let b = call_as(&h, &sa, UPGRADE, dry(raise.clone())).await;
    refused_with(&b, holder_guard::Family::Dids.held_elsewhere());
    assert!(message(&b).contains("org.openvtc.holder-break"), "{b}");
    assert!(message(&b).contains("exported (offline)"), "{b}");

    let b = call_as(
        &h,
        &sa,
        UPGRADE,
        acknowledged(json!({ "did": did, "toLevel": 2, "previousKeys": "revoke", "compromisedSince": SINCE })),
    )
    .await;
    refused_with(&b, holder_guard::LAST_KEY_OF_ROLE);
    assert_eq!(holder_breaks(&h).await, 0);

    // The apply is checked again: an acknowledged preview does not carry it.
    let b = call_as(&h, &sa, UPGRADE, acknowledged(raise.clone())).await;
    let preview_id = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    assert!(preview_id.is_string(), "{b}");
    let mut bare = raise.clone();
    bare["previewId"] = preview_id;
    let b = call_as(&h, &sa, UPGRADE, bare).await;
    refused_with(&b, holder_guard::Family::Dids.held_elsewhere());

    let (_, applied) = h
        .through(&sa, acknowledged(raise.clone()), |p| {
            call_as(&h, &sa, UPGRADE, p)
        })
        .await;
    assert_eq!(applied["outcome"], "applied");
    assert!(
        holder_breaks(&h).await >= 1,
        "every acknowledged use is audited"
    );

    let mediator = h.level_one().await;
    transport(&h, &mediator).await;
    let b = call_as(
        &h,
        &sa,
        UPGRADE,
        acknowledged(dry(
            json!({ "did": mediator, "toLevel": 2, "previousKeys": "retire" }),
        )),
    )
    .await;
    refused_with(&b, holder_guard::Family::Dids.would_strand_transport());
}

/// VTI-KEY-233: retiring a key of a held DID needs the acknowledgement; the
/// mediator's DID is refused with it. A DID that never left is unchanged.
#[tokio::test]
async fn vti_key_233_a_retirement_on_a_held_did_needs_the_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let retire = json!({ "did": did, "verificationMethod": added, "role": "operational" });

    let b = call_as(&h, &sa, RETIRE, dry(retire.clone())).await;
    assert_eq!(b["payload"]["outcome"], "preview", "not held: {b}");

    provisioned(&h, &did).await;
    let b = call_as(&h, &sa, RETIRE, dry(retire.clone())).await;
    refused_with(&b, holder_guard::Family::Dids.held_elsewhere());
    assert!(
        message(&b).contains("provisioned for an integration"),
        "{b}"
    );

    let b = call_as(&h, &sa, RETIRE, acknowledged(dry(retire.clone()))).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert_eq!(holder_breaks(&h).await, 1);

    transport(&h, &did).await;
    let b = call_as(&h, &sa, RETIRE, acknowledged(dry(retire))).await;
    refused_with(&b, holder_guard::Family::Dids.would_strand_transport());
}

/// VTI-KEY-230, VTI-KEY-182: on a held DID a revocation leaving another key
/// of the type in the role goes ahead, no acknowledgement needed; the last
/// one — the emergency replacement — is refused online, acknowledged or not.
/// On the mediator's DID neither is allowed.
#[tokio::test]
async fn vti_key_230_the_last_key_of_a_role_is_not_revoked_online_on_a_held_did() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let only = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    provisioned(&h, &did).await;

    let last = json!({
        "did": did, "role": "operational", "verificationMethod": only,
        "compromisedSince": SINCE,
    });
    let b = call_as(&h, &sa, REVOKE, dry(last.clone())).await;
    refused_with(&b, holder_guard::LAST_KEY_OF_ROLE);
    let b = call_as(&h, &sa, REVOKE, acknowledged(dry(last.clone()))).await;
    refused_with(&b, holder_guard::LAST_KEY_OF_ROLE);
    assert!(!message(&b).contains("org.openvtc.holder-break"), "{b}");

    let second = added_operational(&h, &sa, &did).await;
    let b = call_as(&h, &sa, REVOKE, dry(last.clone())).await;
    assert_eq!(b["payload"]["outcome"], "preview", "another key stays: {b}");
    let b = call_as(
        &h,
        &sa,
        REVOKE,
        dry(json!({
            "did": did, "role": "operational", "verificationMethod": second,
            "compromisedSince": SINCE,
        })),
    )
    .await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");

    transport(&h, &did).await;
    let b = call_as(&h, &sa, REVOKE, acknowledged(dry(last))).await;
    refused_with(&b, holder_guard::Family::Dids.would_strand_transport());
}

/// VTI-KEY-233, VTI-KEY-231, SPEC §8.5: `vta/webvh/dids/rotate-keys/1.0` on a
/// held DID is refused under the `vta/webvh` namespace unless acknowledged,
/// and on the mediator's DID whatever the acknowledgement.
#[tokio::test]
async fn vti_key_233_a_webvh_rotation_of_a_held_did_needs_the_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    let rotate = json!({ "did": did });

    provisioned(&h, &did).await;
    let b = call_as(&h, &sa, ROTATE_KEYS, rotate.clone()).await;
    refused_with(&b, holder_guard::Family::Webvh.held_elsewhere());
    let before = h.head(&did).await.version_id;

    let b = call_as(&h, &sa, ROTATE_KEYS, acknowledged(rotate.clone())).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
    assert_ne!(h.head(&did).await.version_id, before, "rotated");
    assert_eq!(holder_breaks(&h).await, 1);

    transport(&h, &did).await;
    let b = call_as(&h, &sa, ROTATE_KEYS, acknowledged(rotate)).await;
    refused_with(&b, holder_guard::Family::Webvh.would_strand_transport());
}

/// VTI-KEY-233: `vta/webvh/dids/update` on a held DID is refused when its
/// document drops a key, and only then; acknowledged, it is applied.
#[tokio::test]
async fn vti_key_233_a_webvh_update_dropping_a_key_of_a_held_did_needs_the_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    provisioned(&h, &did).await;
    let current = h.head(&did).await.document;

    // Keeps every key: not a break.
    let mut same = current.clone();
    same["alsoKnownAs"] = json!(["https://legacy.example/about"]);
    let b = call_as(
        &h,
        &sa,
        WEBVH_UPDATE,
        json!({ "did": did, "document": same }),
    )
    .await;
    assert!(b["payload"]["code"].is_null(), "{b}");

    let current = h.head(&did).await.document;
    let mut dropped = current.clone();
    let vms = dropped["verificationMethod"].as_array_mut().unwrap();
    let gone = vms.pop().unwrap()["id"].as_str().unwrap().to_string();
    let gone_fragment = gone
        .rsplit_once('#')
        .map_or(gone.clone(), |(_, f)| f.to_string());
    for rel in ["authentication", "assertionMethod", "keyAgreement"] {
        if let Some(list) = dropped[rel].as_array_mut() {
            list.retain(|r| !r.as_str().is_some_and(|r| r.ends_with(&gone_fragment)));
        }
    }
    let update = json!({ "did": did, "document": dropped });
    let b = call_as(&h, &sa, WEBVH_UPDATE, update.clone()).await;
    refused_with(&b, holder_guard::Family::Webvh.held_elsewhere());
    assert!(message(&b).contains(&gone_fragment), "{b}");

    let b = call_as(&h, &sa, WEBVH_UPDATE, acknowledged(update)).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
    assert_eq!(holder_breaks(&h).await, 1);
}

/// `vta/dids/_shared/0.6` §22.5, VTI-KEY-233: at `vta/dids/upgrade/1.5` a
/// raise of a held DID is refused with the declared `vta/dids:heldElsewhere`
/// and its `details`, acknowledged only by the typed `acknowledgeHolderBreak`
/// (the interim `ext` is the earlier versions'). `previousKeys: revoke` is
/// §22.4's, so 1.5, which declares no `lastKeyOfRole`, answers
/// `heldElsewhere` and honours no acknowledgement; the mediator's DID is
/// `vta/dids:wouldStrandTransport`.
#[tokio::test]
async fn section_22_a_raise_of_a_held_did_is_refused_with_the_declared_code() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    vta_webvh::webvh_store::mark_secrets_exported(&h.state.webvh_ks, &did, "offline")
        .await
        .unwrap();
    let raise = json!({ "did": did, "toLevel": 2, "previousKeys": "retire" });

    let b = call_as(&h, &sa, UPGRADE_1_5, dry(raise.clone())).await;
    assert_eq!(super::code(&b), "vta/dids:heldElsewhere", "{b}");
    declared(&b, "vta/dids:heldElsewhere");
    assert_eq!(
        b["payload"]["details"]["holders"][0]["kind"], "secretsExported",
        "{b}"
    );
    assert!(message(&b).contains("acknowledgeHolderBreak"), "{b}");
    assert!(!message(&b).contains("org.openvtc.holder-break"), "{b}");

    // The interim `ext` is not 1.5's acknowledgement.
    let b = call_as(&h, &sa, UPGRADE_1_5, acknowledged(dry(raise.clone()))).await;
    assert_eq!(super::code(&b), "vta/dids:heldElsewhere", "{b}");
    declared(&b, "vta/dids:heldElsewhere");
    assert_eq!(holder_breaks(&h).await, 0);

    let revoke = json!({
        "did": did, "toLevel": 2, "previousKeys": "revoke", "compromisedSince": SINCE,
    });
    let b = call_as(&h, &sa, UPGRADE_1_5, typed(dry(revoke))).await;
    assert_eq!(super::code(&b), "vta/dids:heldElsewhere", "{b}");
    declared(&b, "vta/dids:heldElsewhere");
    // What tells a client this `heldElsewhere` takes no acknowledgement
    // (`vta_cli_common::commands::did_raise::NO_OVERRIDE_MARKERS`).
    assert!(message(&b).contains("VTI-KEY-230"), "{b}");
    assert!(!message(&b).contains("To proceed anyway"), "{b}");
    assert_eq!(
        holder_breaks(&h).await,
        0,
        "never honoured where §22.4 applies"
    );

    let b = call_as(&h, &sa, UPGRADE_1_5, typed(dry(raise.clone()))).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert_eq!(
        holder_breaks(&h).await,
        1,
        "every acknowledged use is audited"
    );

    transport(&h, &did).await;
    let b = call_as(&h, &sa, UPGRADE_1_5, typed(dry(raise))).await;
    assert_eq!(super::code(&b), "vta/dids:wouldStrandTransport", "{b}");
    declared(&b, "vta/dids:wouldStrandTransport");
}

/// A service DID the VTA provisioned — the did-hosting service's — raised to
/// level 2 with hybrid post-quantum keys: `vta/dids/upgrade/1.5` with a
/// `layout` and the typed `acknowledgeHolderBreak`, as `pnm did-mgmt dids
/// upgrade --layout … --acknowledge-holder-break` sends it. The VTA owns the
/// DID (it holds the update and pre-rotation keys, VTI-KEY-226) and the
/// service holds its operating keys (VTI-KEY-227), so the raise is refused
/// without the acknowledgement (VTI-KEY-233) and applied with it, minting
/// every algorithm the layout names in its role, and audited.
#[tokio::test]
async fn vti_key_233_a_held_service_did_is_raised_with_a_hybrid_layout_when_acknowledged() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    provisioned(&h, &did).await;
    let raise = json!({
        "did": did,
        "toLevel": 2,
        "previousKeys": "retire",
        "layout": [
            { "role": "attestation", "algorithms": ["ed25519", "mldsa65"] },
            { "role": "operational", "algorithms": ["ed25519", "mldsa65"] },
            { "role": "messaging", "algorithms": ["x25519", "mlkem768x25519", "mlkem1024"] },
        ],
    });

    let b = call_as(&h, &sa, UPGRADE_1_5, dry(raise.clone())).await;
    declared(&b, "vta/dids:heldElsewhere");
    assert_eq!(holder_breaks(&h).await, 0);

    let (preview, applied) = h
        .through(&sa, typed(raise), |p| call_as(&h, &sa, UPGRADE_1_5, p))
        .await;
    assert_eq!(applied["outcome"], "applied", "{applied}");
    assert_eq!(applied["assuranceLevel"], 2, "{applied}");
    let minted: Vec<(String, String)> = preview["preview"]["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            Some((
                c["role"].as_str()?.to_string(),
                c["keyType"].as_str()?.to_string(),
            ))
        })
        .collect();
    for (role, key_type) in [
        ("attestation", "ed25519"),
        ("attestation", "mldsa65"),
        ("operational", "ed25519"),
        ("operational", "mldsa65"),
        ("messaging", "x25519"),
        ("messaging", "mlkem768x25519"),
        ("messaging", "mlkem1024"),
    ] {
        assert!(
            minted.iter().any(|(r, k)| r == role && k == key_type),
            "{role} {key_type} not in the plan: {preview}"
        );
    }
    assert!(
        holder_breaks(&h).await >= 1,
        "every acknowledged use is audited"
    );
}

/// §22.5 at `vta/dids/keys/retire/1.5`: the declared code, the typed
/// acknowledgement, and `wouldStrandTransport` on the mediator's DID.
#[tokio::test]
async fn section_22_a_retirement_on_a_held_did_is_refused_with_the_declared_code() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let added = added_operational(&h, &sa, &did).await;
    let retire = json!({ "did": did, "verificationMethod": added, "role": "operational" });
    provisioned(&h, &did).await;

    let b = call_as(&h, &sa, RETIRE_1_5, dry(retire.clone())).await;
    assert_eq!(super::code(&b), "vta/dids:heldElsewhere", "{b}");
    declared(&b, "vta/dids:heldElsewhere");
    assert_eq!(b["payload"]["details"]["holders"][0]["kind"], "provisioned");

    let b = call_as(&h, &sa, RETIRE_1_5, typed(dry(retire.clone()))).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert_eq!(holder_breaks(&h).await, 1);

    transport(&h, &did).await;
    let b = call_as(&h, &sa, RETIRE_1_5, typed(dry(retire))).await;
    assert_eq!(super::code(&b), "vta/dids:wouldStrandTransport", "{b}");
    declared(&b, "vta/dids:wouldStrandTransport");
}

/// §22.4 at `vta/dids/keys/revoke/1.5`: the last key of a role of a held DID
/// is the declared `vta/dids:lastKeyOfRole`; the mediator's DID
/// `vta/dids:wouldStrandTransport`.
#[tokio::test]
async fn section_22_the_last_key_of_a_role_is_refused_with_the_declared_code() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, _) = h.create(&sa).await;
    let only = role_ids(&h.head(&did).await.document, "operational")[0].clone();
    provisioned(&h, &did).await;
    let last = json!({
        "did": did, "role": "operational", "verificationMethod": only,
        "compromisedSince": SINCE,
    });

    let b = call_as(&h, &sa, REVOKE_1_5, dry(last.clone())).await;
    assert_eq!(super::code(&b), "vta/dids:lastKeyOfRole", "{b}");
    declared(&b, "vta/dids:lastKeyOfRole");

    transport(&h, &did).await;
    let b = call_as(&h, &sa, REVOKE_1_5, dry(last)).await;
    assert_eq!(super::code(&b), "vta/dids:wouldStrandTransport", "{b}");
    declared(&b, "vta/dids:wouldStrandTransport");
}

/// §22.5 at `vta/webvh/dids/rotate-keys/1.1` and `update/1.5`: the declared
/// `vta/webvh:*` codes (SPEC §8.5) and the typed acknowledgement.
#[tokio::test]
async fn section_22_webvh_changes_of_a_held_did_are_refused_with_the_declared_code() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    provisioned(&h, &did).await;
    let rotate = json!({ "did": did });

    let b = call_as(&h, &sa, ROTATE_KEYS_1_1, rotate.clone()).await;
    assert_eq!(super::code(&b), "vta/webvh:heldElsewhere", "{b}");
    declared(&b, "vta/webvh:heldElsewhere");
    let b = call_as(&h, &sa, ROTATE_KEYS_1_1, acknowledged(rotate.clone())).await;
    assert_eq!(super::code(&b), "vta/webvh:heldElsewhere", "{b}");
    declared(&b, "vta/webvh:heldElsewhere");
    let before = h.head(&did).await.version_id;
    let b = call_as(&h, &sa, ROTATE_KEYS_1_1, typed(rotate)).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
    assert_ne!(h.head(&did).await.version_id, before, "rotated");
    assert_eq!(holder_breaks(&h).await, 1);

    let current = h.head(&did).await.document;
    let mut dropped = current.clone();
    let vms = dropped["verificationMethod"].as_array_mut().unwrap();
    let gone = vms.pop().unwrap()["id"].as_str().unwrap().to_string();
    let gone_fragment = gone
        .rsplit_once('#')
        .map_or(gone.clone(), |(_, f)| f.to_string());
    for rel in ["authentication", "assertionMethod", "keyAgreement"] {
        if let Some(list) = dropped[rel].as_array_mut() {
            list.retain(|r| !r.as_str().is_some_and(|r| r.ends_with(&gone_fragment)));
        }
    }
    let update = json!({ "did": did, "document": dropped });
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, update.clone()).await;
    assert_eq!(super::code(&b), "vta/webvh:heldElsewhere", "{b}");
    declared(&b, "vta/webvh:heldElsewhere");

    transport(&h, &did).await;
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, typed(update)).await;
    assert_eq!(super::code(&b), "vta/webvh:wouldStrandTransport", "{b}");
    declared(&b, "vta/webvh:wouldStrandTransport");
}

mod holder_records {
    use super::*;
    use crate::operations::dids::holder_record::{self, Correction, Owner};

    fn by_operator(reason: &str) -> Correction<'_> {
        Correction {
            actor: "test-operator",
            channel: "vta-cli",
            reason,
        }
    }

    fn stores(h: &H) -> GuardStores<'_> {
        GuardStores::from_app_state(&h.state, None)
    }

    async fn is_held(h: &H, did: &str) -> bool {
        holder_guard::holding(stores(h), did, did)
            .await
            .unwrap()
            .is_held()
    }

    /// VTI-KEY-227: an operator's audited correction ends the evidence there
    /// was, whichever kind, and a release after it counts again.
    #[tokio::test]
    async fn vti_key_227_a_cleared_holder_is_forgotten_until_the_next_release() {
        let h = H::new().await;
        let did = "did:webvh:QmHeld:held.example";
        let (first, second) = ("did:key:z6MkFirst", "did:key:z6MkSecond");
        provisioned(&h, did).await;
        vta_audit::record_with_detail_best_effort(
            &h.state.audit_sink,
            "key.secret_export",
            "did:key:z6MkAdmin",
            Some(&format!("{did}#key-1")),
            "success",
            Some("trust-task"),
            None,
            None,
        )
        .await;
        for credential in [first, second, first] {
            vta_webvh::webvh_store::mark_secrets_exported(&h.state.webvh_ks, did, "trust-task")
                .await
                .unwrap();
            holder_record::record_taken(
                &h.state.webvh_ks,
                did,
                Some(credential),
                Some("trust-registry"),
                "trust-task",
            )
            .await
            .unwrap();
        }
        let r = holder_record::read(stores(&h), did).await.unwrap();
        assert_eq!(r.row.owner, Owner::ThisVta);
        assert_eq!(
            r.row
                .taken
                .iter()
                .map(|t| t.credential.as_deref().unwrap())
                .collect::<Vec<_>>(),
            [first, second],
            "one row per credential"
        );

        // One credential alone: the rest still holds the DID.
        let r = holder_record::clear(stores(&h), did, Some(first), by_operator("host retired"))
            .await
            .unwrap();
        assert_eq!(r.row.taken.len(), 1);
        assert!(is_held(&h, did).await);
        assert!(
            holder_record::clear(stores(&h), did, Some(first), by_operator("again"))
                .await
                .is_err(),
            "nothing left to clear"
        );

        let r = holder_record::clear(stores(&h), did, None, by_operator("all retired"))
            .await
            .unwrap();
        assert!(!r.is_held(), "{r:?}");
        assert!(!is_held(&h, did).await);
        let audit = h.audit_text().await;
        assert!(audit.contains(holder_record::CLEARED_ACTION));
        assert!(audit.contains("all retired"));

        // Taken again, by either writer: held again.
        holder_record::record_taken(&h.state.webvh_ks, did, Some(second), None, "trust-task")
            .await
            .unwrap();
        assert!(
            is_held(&h, did).await,
            "the provisioned marker counts again"
        );
        holder_record::clear(stores(&h), did, None, by_operator("gone"))
            .await
            .unwrap();
        vta_webvh::webvh_store::mark_secrets_exported(&h.state.webvh_ks, did, "offline")
            .await
            .unwrap();
        assert!(is_held(&h, did).await);
    }

    /// This VTA's own mediator is a holder no correction ends.
    #[tokio::test]
    async fn the_transport_is_never_cleared() {
        let h = H::new().await;
        let did = "did:webvh:QmMediator:mediator.example";
        let stores = GuardStores::from_app_state(&h.state, Some(did));
        assert!(
            holder_record::clear(stores, did, None, by_operator("x"))
                .await
                .is_err()
        );
        assert!(
            holder_guard::holding(stores, did, did)
                .await
                .unwrap()
                .is_transport()
        );
    }

    /// An unreadable row refuses, whatever it would have said.
    #[tokio::test]
    async fn an_unreadable_record_fails_closed() {
        let h = H::new().await;
        let did = "did:webvh:QmBroken:broken.example";
        h.state
            .webvh_ks
            .insert_raw(
                format!("{}{did}", holder_record::HOLDER_PREFIX),
                b"{\"owner\":{\"kind\":\"somebodyNew\"}}".to_vec(),
            )
            .await
            .unwrap();
        assert!(holder_guard::holding(stores(&h), did, did).await.is_err());
        assert!(
            holder_record::other_owner(&h.state.webvh_ks, did)
                .await
                .is_err()
        );
    }

    /// VTI-KEY-226: while another party owns the DID's key changes, this VTA
    /// writes no entry of its log, on either path and with no override; taken
    /// back, it does again.
    #[tokio::test]
    async fn vti_key_226_only_the_owner_changes_a_dids_keys() {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let (did, _) = h.create(&sa).await;
        let added = added_operational(&h, &sa, &did).await;
        let level_one = h.level_one().await;
        let other = "did:webvh:QmOther:other-vta.example";
        for d in [&did, &level_one] {
            holder_record::set_owner(
                stores(&h),
                d,
                Owner::Vta(other.into()),
                by_operator("moved to the other site"),
            )
            .await
            .unwrap();
        }
        assert!(h.audit_text().await.contains(holder_record::OWNER_ACTION));

        let retire = json!({ "did": did, "verificationMethod": added, "role": "operational" });
        let b = call_as(&h, &sa, RETIRE_1_5, typed(dry(retire.clone()))).await;
        assert_eq!(super::super::code(&b), "vta/dids:notOwner", "{b}");
        assert_eq!(b["payload"]["details"]["owner"], other, "{b}");
        let b = call_as(&h, &sa, RETIRE, acknowledged(dry(retire.clone()))).await;
        refused_with(&b, holder_guard::NOT_OWNER);

        let update = json!({ "did": level_one, "ttl": 600 });
        let b = call_as(&h, &sa, WEBVH_UPDATE, acknowledged(update.clone())).await;
        assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
        assert!(message(&b).contains(other), "{b}");

        holder_record::set_owner(stores(&h), &did, Owner::ThisVta, by_operator("back"))
            .await
            .unwrap();
        let b = call_as(&h, &sa, RETIRE_1_5, dry(retire)).await;
        assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    }

    /// A hand-over names a DID, for an identity held here.
    #[tokio::test]
    async fn a_hand_over_needs_a_did_and_an_identity_held_here() {
        let h = H::new().await;
        let did = h.level_one().await;
        for (d, owner) in [
            (did.as_str(), Owner::Vta("the other VTA".into())),
            (did.as_str(), Owner::Service(format!("{did}#key-0"))),
            (
                "did:webvh:QmNobody:nobody.example",
                Owner::Vta("did:web:vta.example".into()),
            ),
        ] {
            assert!(
                holder_record::set_owner(stores(&h), d, owner, by_operator("x"))
                    .await
                    .is_err(),
                "{d}"
            );
        }
        assert_eq!(
            holder_record::other_owner(&h.state.webvh_ks, &did)
                .await
                .unwrap(),
            None
        );
    }

    /// The list joins the ACL's holders of record to the stored row, and
    /// leaves out a DID nobody else holds.
    #[tokio::test]
    async fn the_list_names_every_held_did_once() {
        let h = H::new().await;
        let held = h.level_one().await;
        let _free = h.level_one().await;
        let mut entry = vti_common::acl::AclEntry::new(
            "did:key:z6MkHolder",
            vti_common::acl::Role::Initiator,
            "did:key:z6MkRoot",
        )
        .with_contexts(vec!["ctx".into()])
        .with_capabilities(vec![vti_common::acl::Capability::ContextSecretsRelease]);
        entry.entry_id = Some("entry-1".into());
        vti_common::acl::store_acl_entry(&h.state.acl_ks, &entry)
            .await
            .unwrap();
        let (_, bytes) = vti_common::acl::get_acl_entry_with_bytes(&h.state.acl_ks, &entry.did)
            .await
            .unwrap()
            .unwrap();
        assert!(
            vti_common::acl::mark_secrets_holder(
                &h.state.acl_ks,
                &vti_common::acl::SecretsHolder::new("entry-1", &entry.did, held.clone()),
                bytes,
            )
            .await
            .unwrap()
        );
        let listed = holder_record::list(stores(&h)).await.unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].did, held);
        assert_eq!(listed[0].entries[0].subject, entry.did);
    }
}
