//! The interim held-key guard (VTI-KEY-230, VTI-KEY-231, VTI-KEY-233;
//! `operations::did_webvh::holder_guard`) through the handlers of every
//! break-before-make change it covers: `vta/dids/upgrade`,
//! `vta/dids/keys/retire`, `vta/dids/keys/revoke`, `vta/webvh/dids/update`
//! and `vta/webvh/dids/rotate-keys` (`vta/dids/posture/set` is held in
//! `dids_posture_tests`, `vta/dids/keys/add` in `dids_keys_add_tests`). For each: the refusal on a held DID, the override
//! accepted where one is allowed, and the override refused on the mediator's
//! DID and for the last key. A child of the rotation tests, whose harness it
//! shares.

use serde_json::{Value, json};

use super::*;
use crate::operations::did_webvh::holder_guard::{self, Evidence, GuardStores};
use vta_sdk::protocols::audit_management::list::AuditLogEntry;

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
const WEBVH_UPDATE_1_4: &str = vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_4;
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

/// The outcomes of the `did.keys.holder_break` rows, sorted: two rows of one
/// second have no order.
async fn holder_breaks(h: &H) -> Vec<String> {
    let mut outcomes: Vec<String> = holder_break_rows(h)
        .await
        .into_iter()
        .map(|row| row.outcome)
        .collect();
    outcomes.sort();
    outcomes
}

async fn holder_break_rows(h: &H) -> Vec<AuditLogEntry> {
    let rows = h.state.audit_ks.prefix_iter_raw("").await.unwrap();
    rows.iter()
        .filter_map(|(_, raw)| crate::operations::audit::read_row(raw))
        .filter(|row| row.action == holder_guard::HOLDER_BREAK_ACTION)
        .collect()
}

/// An applied change: about to be made, then made.
const APPLIED: [&str; 2] = ["pending", "success"];
/// A dry run or a refusal of the guard's: no row.
const NONE: [&str; 0] = [];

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
        WEBVH_UPDATE | WEBVH_UPDATE_1_4 | WEBVH_UPDATE_1_5 => {
            crate::trust_tasks::webvh::handle_dids_update(&h.state, &caller.auth, doc).await
        }
        vta_sdk::trust_tasks::TASK_WEBVH_DIDS_DELETE_1_0 => {
            crate::trust_tasks::webvh::handle_dids_delete(&h.state, &caller.auth, doc).await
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
    assert_eq!(holder_breaks(&h).await, NONE);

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
    assert_eq!(holder_breaks(&h).await, APPLIED);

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
    assert_eq!(holder_breaks(&h).await, NONE, "a dry run");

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

    let second = h
        .add(
            &sa,
            acknowledged(json!({ "did": did, "role": "operational", "keyType": "ed25519" })),
        )
        .await["keys"][0]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string();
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
    assert_eq!(holder_breaks(&h).await, APPLIED);

    transport(&h, &did).await;
    let b = call_as(&h, &sa, ROTATE_KEYS, acknowledged(rotate)).await;
    refused_with(&b, holder_guard::Family::Webvh.would_strand_transport());
}

/// The VTA's own log is not guarded, also where the VTA is configured with that
/// log's did:scid. A log of the same identity at another address is.
#[tokio::test]
async fn a_webvh_change_is_unguarded_for_the_own_log_alone() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    provisioned(&h, &did).await;
    let id = vta_webvh::webvh_store::ScidIdentity::of(&did, true, true).unwrap();
    vta_webvh::webvh_store::store_scid_identity(&h.state.webvh_ks, &id)
        .await
        .unwrap();
    let scid = did.split(':').nth(2).unwrap();
    let elsewhere = format!("did:webvh:{scid}:elsewhere.example");
    let held = holder_guard::Family::Webvh.held_elsewhere();
    for (own, guarded) in [(&did, false), (&id.scid_did, false), (&elsewhere, true)] {
        h.state.config.write().await.vta_did = Some(own.clone());
        let b = call_as(&h, &sa, ROTATE_KEYS, json!({ "did": did })).await;
        assert_eq!(b.to_string().contains(held), guarded, "{own}: {b}");
    }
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
    assert_eq!(holder_breaks(&h).await, APPLIED);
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
    assert_eq!(holder_breaks(&h).await, NONE);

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
        NONE,
        "never honoured where §22.4 applies"
    );

    let b = call_as(&h, &sa, UPGRADE_1_5, typed(dry(raise.clone()))).await;
    assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    assert_eq!(holder_breaks(&h).await, NONE, "a dry run");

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
    assert_eq!(holder_breaks(&h).await, NONE);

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
    assert_eq!(holder_breaks(&h).await, APPLIED);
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
    assert_eq!(holder_breaks(&h).await, NONE, "a dry run");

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
    assert_eq!(holder_breaks(&h).await, APPLIED);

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

/// VTI-KEY-228, VTI-KEY-233: `vta/webvh/dids/update` does not list a key the
/// holder of a DID does not have, an ML-KEM-1024 key the VTA mints or one in the caller's
/// document, unless that is acknowledged.
#[tokio::test]
async fn vti_key_233_an_update_that_adds_a_key_to_a_held_did_needs_the_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let list = |did: &str| json!({ "did": did, "mlKem1024KeyAgreement": true });

    let free = h.level_one().await;
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, list(&free)).await;
    assert!(b["payload"]["code"].is_null(), "not held: {b}");

    let did = h.level_one().await;
    provisioned(&h, &did).await;
    let before = h.head(&did).await;
    let mut document = before.document.clone();
    let new = json!({
        "id": format!("{did}#key-9"), "type": "Multikey", "controller": did,
        "publicKeyMultibase": "z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
    });
    document["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(new);
    let supplied = json!({ "did": did, "document": document });
    for (payload, names) in [(list(&did), "ML-KEM-1024"), (supplied.clone(), "#key-9")] {
        let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, payload.clone()).await;
        declared(&b, "vta/webvh:heldElsewhere");
        assert!(message(&b).contains("the update publishes"), "{b}");
        assert!(message(&b).contains(names), "{b}");
        // 1.4 declares no code and takes the interim form alone.
        for payload in [payload.clone(), typed(payload)] {
            let b = call_as(&h, &sa, WEBVH_UPDATE_1_4, payload).await;
            assert!(!b["payload"]["code"].is_null(), "{b}");
        }
    }
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_4, list(&did)).await;
    refused_with(&b, holder_guard::Family::Webvh.held_elsewhere());
    assert_eq!(h.head(&did).await.version_id, before.version_id);
    assert_eq!(holder_breaks(&h).await, NONE);

    let b = call_as(&h, &sa, WEBVH_UPDATE_1_4, acknowledged(supplied)).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, typed(list(&did))).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
    let (listed, ..) =
        crate::operations::did_webvh::ml_kem_1024_report(&h.head(&did).await.document, &did);
    assert!(listed);
    assert_eq!(
        holder_breaks(&h).await,
        ["pending", "pending", "success", "success"]
    );
    // Listed already: nothing is added, so nothing is asked.
    let profile = json!({ "did": did, "mlKem1024KeyAgreement": true });
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, profile).await;
    assert!(
        message(&b).contains("noChange") || super::code(&b).ends_with("noChange"),
        "{b}"
    );

    // On the connected mediator too: nobody uses the key until the profile is
    // advertised, and VTI-KEY-231 is about keys taken away.
    let mediator = h.level_one().await;
    transport(&h, &mediator).await;
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, list(&mediator)).await;
    declared(&b, "vta/webvh:heldElsewhere");
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, typed(list(&mediator))).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
}

fn didcomm_service(did: &str) -> Value {
    json!({
        "id": format!("{did}#didcomm"), "type": "DIDCommMessaging",
        "serviceEndpoint": [{ "uri": "https://m.example", "accept": ["didcomm/v2"] }],
    })
}

/// VTI-KEY-228, VTI-KEY-231: advertising the hybrid profile is what has senders use a listed
/// ML-KEM-1024 key, by the flag or in the caller's document. It needs the acknowledgement, and
/// on the connected mediator it is offline.
#[tokio::test]
async fn vti_key_228_advertising_the_hybrid_profile_of_a_held_did_needs_the_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    let mut document = h.head(&did).await.document;
    document["service"] = json!([didcomm_service(&did)]);
    let listed = json!({ "did": did, "document": document, "mlKem1024KeyAgreement": true });
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, listed).await;
    assert!(b["payload"]["code"].is_null(), "not held yet: {b}");
    provisioned(&h, &did).await;

    let before = h.head(&did).await;
    let mut hybrid = before.document.clone();
    assert!(vta_sdk::did_templates::set_pq_hybrid_accept(
        &mut hybrid,
        true
    ));
    let by_flag = json!({ "did": did, "pqHybridDidcomm": true });
    let by_document = json!({ "did": did, "document": hybrid });
    for payload in [by_flag.clone(), by_document.clone()] {
        let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, payload).await;
        declared(&b, "vta/webvh:heldElsewhere");
        assert!(message(&b).contains("advertises the hybrid"), "{b}");
    }
    transport(&h, &did).await;
    for payload in [by_flag.clone(), by_document] {
        let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, typed(payload)).await;
        declared(&b, "vta/webvh:wouldStrandTransport");
        assert!(message(&b).contains("vta did-mgmt dids edit"), "{b}");
    }
    assert_eq!(h.head(&did).await.version_id, before.version_id);

    h.state.config.write().await.messaging = None;
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, typed(by_flag)).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
    assert!(holder_guard::advertises_pq_hybrid(
        &h.head(&did).await.document
    ));
    // Taking the profile away has senders use no key the holder lacks.
    let off = json!({ "did": did, "pqHybridDidcomm": false });
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, off).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
}

/// VTI-KEY-231, VTI-KEY-233: a key taken out of its relationship is lost to its holder although
/// its method stays, and one put back is a change as well.
#[tokio::test]
async fn vti_key_233_a_key_taken_out_of_its_relationship_needs_the_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    provisioned(&h, &did).await;
    let before = h.head(&did).await;
    for relationship in ["authentication", "keyAgreement"] {
        let mut document = before.document.clone();
        assert!(
            document[relationship]
                .as_array()
                .is_some_and(|l| !l.is_empty())
        );
        document[relationship] = json!([]);
        let update = json!({ "did": did, "document": document });
        h.state.config.write().await.messaging = None;
        let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, update.clone()).await;
        declared(&b, "vta/webvh:heldElsewhere");
        assert!(message(&b).contains(relationship), "{b}");
        transport(&h, &did).await;
        let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, typed(update)).await;
        declared(&b, "vta/webvh:wouldStrandTransport");
    }
    assert_eq!(h.head(&did).await.version_id, before.version_id);
}

/// A key the VTA does not hold is the caller's own: the refusal says so, and the mediator can
/// have its own new key listed.
#[tokio::test]
async fn a_key_of_the_callers_own_is_listed_with_the_acknowledgement() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    transport(&h, &did).await;
    let mut document = h.head(&did).await.document;
    document["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": format!("{did}#key-9"), "type": "Multikey", "controller": did,
            "publicKeyMultibase": "z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
        }));
    let update = json!({ "did": did, "document": document });
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, update.clone()).await;
    declared(&b, "vta/webvh:heldElsewhere");
    assert!(message(&b).contains("does not hold"), "{b}");
    assert!(!message(&b).contains("reprovision"), "{b}");
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, typed(update)).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
}

/// A log whose last entry cannot be read says nothing about the change, so it is refused.
#[tokio::test]
async fn an_unreadable_log_head_refuses_the_change() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    provisioned(&h, &did).await;
    let log = vta_webvh::webvh_store::get_did_log(&h.state.webvh_ks, &did)
        .await
        .unwrap()
        .unwrap();
    vta_webvh::webvh_store::store_did_log(&h.state.webvh_ks, &did, &format!("{log}\nnot json\n"))
        .await
        .unwrap();
    let list = json!({ "did": did, "mlKem1024KeyAgreement": true });
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, typed(list)).await;
    assert!(!b["payload"]["code"].is_null(), "{b}");
    assert_eq!(holder_breaks(&h).await, NONE);
}

/// A bundle holds keys in force alone; one the document lists while its entry waits for the host
/// is named, so that it is not missed.
#[tokio::test]
async fn a_listed_key_that_is_not_in_force_is_named_for_a_reprovision() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_one().await;
    let mut context = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    context.did = Some(did.clone());
    crate::contexts::store_context(&h.state.contexts_ks, &context)
        .await
        .unwrap();
    let list = json!({ "did": did, "mlKem1024KeyAgreement": true });
    let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, list).await;
    assert!(b["payload"]["code"].is_null(), "{b}");
    let deps = crate::operations::export::ExportDeps {
        approvers: Some(&h.state.approvers),
        keys_ks: &h.state.keys_ks,
        contexts_ks: &h.state.contexts_ks,
        imported_ks: &h.state.imported_ks,
        audit: &h.state.audit_sink,
        acl_ks: &h.state.acl_ks,
        plans_ks: &h.state.dids_plans_ks,
        webvh_ks: &h.state.webvh_ks,
        webs_ks: &h.state.webs_ks,
        engine: &h.state.key_engine,
    };
    let named = || crate::operations::export::listed_not_in_force(&deps, CONTEXT);
    assert!(named().await.unwrap().is_empty(), "in force");

    // As the entry leaves it until its host has confirmed it.
    let id = crate::operations::did_webvh::ml_kem_1024_report(&h.head(&did).await.document, &did)
        .1
        .unwrap();
    let mut record: crate::keys::KeyRecord = h
        .state
        .keys_ks
        .get(crate::keys::store_key(&id))
        .await
        .unwrap()
        .unwrap();
    h.state
        .keys_ks
        .remove(crate::keys::store_key(&id))
        .await
        .unwrap();
    record.key_id = format!("{id}@rotating-{}", uuid::Uuid::new_v4());
    record.status = crate::keys::KeyStatus::Revoked;
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&record.key_id), &record)
        .await
        .unwrap();
    assert_eq!(named().await.unwrap(), [id]);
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
                &h.state.acl_ks,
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

        // The markers stay, as history; what they say ended.
        assert!(
            vta_webvh::webvh_store::secrets_exported(&h.state.webvh_ks, did)
                .await
                .unwrap()
                .is_some()
        );

        // Taken again: held again, by the new release alone.
        for round in ["gone", "gone again"] {
            holder_record::record_exported(
                &h.state.webvh_ks,
                &h.state.acl_ks,
                did,
                Some(second),
                "offline",
            )
            .await
            .unwrap();
            assert_eq!(
                holder_guard::holding(stores(&h), did, did)
                    .await
                    .unwrap()
                    .evidence,
                [Evidence::SecretsExported("offline".into())]
            );
            holder_record::clear(stores(&h), did, None, by_operator(round))
                .await
                .unwrap();
            assert!(!is_held(&h, did).await);
        }
    }

    /// The guard and the record agree for a DID presented as its did:scid,
    /// whichever name a release or an operator used.
    #[tokio::test]
    async fn a_release_under_the_scid_name_holds_the_log() {
        let h = H::new().await;
        let did = h.level_one().await;
        let id = vta_webvh::webvh_store::ScidIdentity::of(&did, true, true).unwrap();
        vta_webvh::webvh_store::store_scid_identity(&h.state.webvh_ks, &id)
            .await
            .unwrap();
        let with_src = vta_sdk::did_scid::scid_forms(&did).unwrap().1;
        for name in [&id.scid_did, &with_src, &did] {
            holder_record::record_exported(
                &h.state.webvh_ks,
                &h.state.acl_ks,
                name,
                Some("did:key:z6MkFirst"),
                "trust-task",
            )
            .await
            .unwrap();
            for asked in [&did, &id.scid_did] {
                assert!(
                    holder_guard::holding(stores(&h), asked, &did)
                        .await
                        .unwrap()
                        .is_held(),
                    "released to {name}, asked by {asked}"
                );
                let r = holder_record::read(stores(&h), asked).await.unwrap();
                assert!(r.is_held() && r.did == did, "{r:?}");
            }
            holder_record::clear(stores(&h), &did, None, by_operator("gone"))
                .await
                .unwrap();
            for asked in [&did, &id.scid_did] {
                assert!(
                    !holder_guard::holding(stores(&h), asked, &did)
                        .await
                        .unwrap()
                        .is_held(),
                    "cleared, asked by {asked}"
                );
            }
        }
    }

    /// Releases at once all land: each lost race waits a moment and reads
    /// again. A race is lost only to a write that landed, so as many writers as
    /// there are attempts all get through, however slow the machine is.
    #[tokio::test]
    async fn releases_at_once_are_all_recorded() {
        let h = H::new().await;
        let writers = holder_record::WRITE_ATTEMPTS;
        let did = "did:webvh:QmMany:many.example";
        let (webvh, acl) = (&h.state.webvh_ks, &h.state.acl_ks);
        let all = futures_util::future::join_all((0..writers).map(|i| async move {
            let credential = format!("did:key:z6Mk{i}");
            holder_record::record_taken(webvh, acl, did, Some(&credential), None, "x").await
        }))
        .await;
        for done in all {
            done.unwrap();
        }
        let row = holder_record::row(webvh, did).await.unwrap();
        assert_eq!(row.taken.len(), writers as usize);
    }

    /// A credential its holder replaced (VTI-ACL-052) is read as it is now,
    /// is cleared by that name, and stays one holder when it takes the keys
    /// again.
    #[tokio::test]
    async fn a_replaced_credential_is_followed() {
        let h = H::new().await;
        let did = "did:webvh:QmHeld:held.example";
        let acl = &h.state.acl_ks;
        let (old, new) = ("did:key:z6MkProvisioned", "did:key:z6MkReplaced");
        let entry =
            vti_common::acl::AclEntry::new(old, vti_common::acl::Role::Admin, "did:key:z6MkRoot")
                .with_contexts(vec!["ctx".into()]);
        vti_common::acl::store_acl_entry(acl, &entry).await.unwrap();
        let take = |credential: &'static str| {
            holder_record::record_taken(
                &h.state.webvh_ks,
                acl,
                did,
                Some(credential),
                None,
                "provision-integration",
            )
        };
        take(old).await.unwrap();

        let (stored, bytes) = vti_common::acl::get_acl_entry_with_bytes(acl, old)
            .await
            .unwrap()
            .unwrap();
        let mut moved = stored;
        moved.did = new.into();
        assert!(matches!(
            vti_common::acl::move_acl_entry_if_unchanged(acl, old, bytes, &moved)
                .await
                .unwrap(),
            vti_common::store::MoveOutcome::Moved
        ));
        let credentials = || async {
            holder_record::read(stores(&h), did)
                .await
                .unwrap()
                .row
                .taken
                .into_iter()
                .map(|t| t.credential.unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(credentials().await, [new]);
        take(new).await.unwrap();
        assert_eq!(credentials().await, [new]);
        holder_record::clear(stores(&h), did, Some(new), by_operator("gone"))
            .await
            .unwrap();
        assert!(credentials().await.is_empty());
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
                None,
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

        holder_record::set_owner(stores(&h), None, &did, Owner::ThisVta, by_operator("back"))
            .await
            .unwrap();
        let b = call_as(&h, &sa, RETIRE_1_5, dry(retire)).await;
        assert_eq!(b["payload"]["outcome"], "preview", "{b}");
    }

    /// VTI-KEY-226: a DID another party owns is not deleted online, whether
    /// its host is still registered here or not: that would end the owner's
    /// log. Offline, its local record alone can go, and no host is contacted.
    #[tokio::test]
    async fn vti_key_226_only_the_owner_deletes_a_published_log() {
        use crate::operations::did_webvh as ops;
        use vta_webvh::webvh_store;

        let h = H::new().await;
        let sa = Caller::super_admin();
        let did = h.level_one().await;
        let webvh = &h.state.webvh_ks;
        let mut record = webvh_store::get_did(webvh, &did).await.unwrap().unwrap();
        record.server_id = "host".into();
        webvh_store::store_did(webvh, &record).await.unwrap();
        let other = "did:web:other.example";
        holder_record::set_owner(
            stores(&h),
            None,
            &did,
            Owner::Vta(other.into()),
            by_operator("moved"),
        )
        .await
        .unwrap();
        let delete = vta_sdk::trust_tasks::TASK_WEBVH_DIDS_DELETE_1_0;
        let b = call_as(&h, &sa, delete, json!({ "did": did })).await;
        assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
        assert!(message(&b).contains(other), "{b}");
        assert!(message(&b).contains("--local-only"), "{b}");

        let resolver = h.state.did_resolver.as_ref().unwrap();
        let deps = ops::WebvhDeps::from_app_state(&h.state, resolver);
        assert!(matches!(
            ops::remove_host_copy(&deps, &did, Some("did:web:this-vta.example"))
                .await
                .unwrap(),
            ops::HostCopy::Unconfirmed { reason, .. } if reason.contains(other)
        ));
        assert!(webvh_store::get_did(webvh, &did).await.unwrap().is_some());

        // The server is registered: only the ownership allows it.
        let now = affinidi_time::now();
        webvh_store::store_server(
            webvh,
            &vta_sdk::webvh::WebvhServerRecord {
                id: "host".into(),
                did: "did:web:host.invalid".into(),
                label: None,
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .unwrap();
        let options = ops::DeleteDidOptions::local_only();
        let plan = ops::plan_did_deletion_with(&deps, &sa.auth, &did, None, options)
            .await
            .unwrap();
        assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
        assert_eq!(plan.other_owner, Some(Owner::Vta(other.into())));
        let done = ops::delete_did_webvh_with(
            &deps,
            &sa.auth,
            &did,
            Some("did:web:this-vta.example"),
            "test",
            options,
        )
        .await
        .unwrap();
        let left = done.daemon_cleanup_error.unwrap();
        assert!(
            left.contains(other) && left.contains("left in place"),
            "{left}"
        );
        assert!(webvh_store::get_did(webvh, &did).await.unwrap().is_none());
    }

    /// VTI-KEY-226: what a restore leaves (a detached DID handed over since)
    /// is not pushed over the owner's log.
    #[tokio::test]
    async fn vti_key_226_a_did_owned_elsewhere_is_not_registered() {
        use crate::operations::did_webvh as ops;
        let h = H::new().await;
        let sa = Caller::super_admin();
        let did = h.level_one().await;
        let resolver = h.state.did_resolver.as_ref().unwrap();
        let deps = ops::WebvhDeps::from_app_state(&h.state, resolver);
        let register = || {
            let params = ops::RegisterDidWithServerParams {
                did: did.clone(),
                server_id: "host".into(),
                force: true,
                domain: None,
                admission: None,
                referral: None,
            };
            ops::register_did_with_server(&deps, &sa.auth, params, None, "test")
        };
        let other = Owner::Vta("did:web:other.example".into());
        holder_record::set_owner(stores(&h), None, &did, other, by_operator("moved"))
            .await
            .unwrap();
        assert!(matches!(
            register().await,
            Err(ops::RegisterDidWithServerError::NotOwner(m)) if m.contains("other.example")
        ));
        holder_record::set_owner(stores(&h), None, &did, Owner::ThisVta, by_operator("back"))
            .await
            .unwrap();
        assert!(matches!(
            register().await,
            Err(ops::RegisterDidWithServerError::ServerNotFound(_))
        ));
    }

    /// The owner is asked before the holders: no acknowledgement is asked for,
    /// or audited, for a change that is refused anyway.
    #[tokio::test]
    async fn the_owner_is_checked_before_the_holders() {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let did = h.level_one().await;
        provisioned(&h, &did).await;
        let other = "did:web:other.example";
        holder_record::set_owner(
            stores(&h),
            None,
            &did,
            Owner::Vta(other.into()),
            by_operator("moved"),
        )
        .await
        .unwrap();
        let rotate = json!({ "did": did });
        for request in [rotate.clone(), typed(rotate)] {
            let b = call_as(&h, &sa, ROTATE_KEYS_1_1, request).await;
            assert_eq!(b["payload"]["details"]["reason"], "conflict", "{b}");
            assert!(message(&b).contains(other), "{b}");
        }
        assert_eq!(holder_breaks(&h).await, NONE);
    }

    /// An imported log says that its owner is assumed, until an operator names
    /// one.
    #[tokio::test]
    async fn an_imported_logs_owner_is_assumed_until_it_is_named() {
        let h = H::new().await;
        let did = h.level_one().await;
        holder_record::record_imported(&h.state.webvh_ks, &did)
            .await
            .unwrap();
        let listed = holder_record::list(stores(&h)).await.unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert!(listed[0].row.imported_at.is_some());
        let r = holder_record::set_owner(
            stores(&h),
            None,
            &did,
            Owner::ThisVta,
            by_operator("it is ours"),
        )
        .await
        .unwrap();
        assert_eq!((r.row.owner, r.row.imported_at), (Owner::ThisVta, None));
        assert!(h.audit_text().await.contains("assumed at import"));
        assert!(holder_record::list(stores(&h)).await.unwrap().is_empty());
    }

    /// The log line of an import says who owns the DID's key changes: this
    /// VTA, until an operator names the owner, or the one already named.
    #[tokio::test]
    async fn an_imports_log_line_says_who_owns_the_key_changes() {
        #[derive(Clone, Default)]
        struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let other = "did:web:other-vta.example";
        for named in [false, true] {
            let h = H::new().await;
            let did = h.level_one().await;
            if named {
                let owner = Owner::Vta(other.into());
                holder_record::set_owner(stores(&h), None, &did, owner, by_operator("moved"))
                    .await
                    .unwrap();
            }
            let log = Captured::default();
            let to = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || vti_common::terminal::LogWriter::new(to.clone()))
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            holder_record::record_imported(&h.state.webvh_ks, &did)
                .await
                .unwrap();
            drop(guard);
            let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            assert!(log.contains("imported a log signed elsewhere"), "{log}");
            assert_eq!(
                log.contains("this VTA counts as the owner"),
                !named,
                "{log}"
            );
            assert_eq!(log.contains(other), named, "{log}");
            let row = holder_record::row(&h.state.webvh_ks, &did).await.unwrap();
            assert_eq!(row.imported_at.is_none(), named, "{row:?}");
        }
    }

    /// This VTA is never recorded as another party, under any of its names,
    /// and its own identity is never handed over.
    #[tokio::test]
    async fn this_vta_is_not_another_party() {
        let h = H::new().await;
        let (own, did) = (h.level_one().await, h.level_one().await);
        let id = vta_webvh::webvh_store::ScidIdentity::of(&own, true, true).unwrap();
        vta_webvh::webvh_store::store_scid_identity(&h.state.webvh_ks, &id)
            .await
            .unwrap();
        let other = "did:web:other.example".to_string();
        for (d, owner) in [
            (&did, Owner::Vta(own.clone())),
            (&did, Owner::Service(id.scid_did.clone())),
            (&own, Owner::Vta(other.clone())),
            (&id.scid_did, Owner::Vta(other)),
        ] {
            assert!(
                holder_record::set_owner(stores(&h), Some(&own), d, owner, by_operator("typo"))
                    .await
                    .is_err(),
                "{d}"
            );
        }
    }

    /// A hand-over names a DID, for a did:webvh by the name it has here, or by
    /// the one a host lists it under where it is not held here.
    #[tokio::test]
    async fn a_hand_over_needs_a_did_and_a_name_that_is_found_again() {
        let h = H::new().await;
        let did = h.level_one().await;
        let vta = || Owner::Vta("did:web:vta.example".into());
        let moved = format!(
            "did:webvh:{}:elsewhere.example",
            vta_sdk::did_scid::scid_of(&did).unwrap()
        );
        for (d, owner) in [
            (did.as_str(), Owner::Vta("the other VTA".into())),
            (did.as_str(), Owner::Service(format!("{did}#key-0"))),
            ("did:web:nobody.example", vta()),
            ("did:scid:vh:1:QmNobody", vta()),
            ("did:webvh:QmNobody", vta()),
            ("did:webvh:QmNobody:nobody.example#key-0", vta()),
            ("did:webvh:QmNobody:nobody.example ", vta()),
            // Held here, under its own address.
            (moved.as_str(), vta()),
            // Nothing to take back.
            ("did:webvh:QmNobody:nobody.example", Owner::ThisVta),
        ] {
            assert!(
                holder_record::set_owner(stores(&h), None, d, owner, by_operator("x"))
                    .await
                    .is_err(),
                "{d}"
            );
        }
        assert!(
            holder_record::other_owners(&h.state.webvh_ks)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(!h.audit_text().await.contains(holder_record::OWNER_ACTION));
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

    const OTHER: &str = "did:web:other.example";

    async fn hand_over(h: &H, did: &str) -> Result<holder_record::HolderRecord, AppError> {
        let owner = Owner::Vta(OTHER.into());
        holder_record::set_owner(stores(h), None, did, owner, by_operator("moved")).await
    }

    async fn retire_orphan(h: &H, sa: &Caller, slot: &str) -> serde_json::Value {
        let doc = doc_with(
            &sa.auth.did,
            vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_RETIRE_ORPHAN_0_1,
            json!({ "serverId": "stub-host", "slotId": slot }),
        );
        body(
            &crate::trust_tasks::webvh::handle_servers_retire_orphan(&h.state, &sa.auth, doc).await,
        )
    }

    async fn reconcile(h: &H, sa: &Caller) -> serde_json::Value {
        let doc = doc_with(
            &sa.auth.did,
            vta_sdk::trust_tasks::TASK_WEBVH_SERVERS_RECONCILE_0_1,
            json!({ "serverId": "stub-host" }),
        );
        body(&crate::trust_tasks::webvh::handle_servers_reconcile(&h.state, &sa.auth, doc).await)
    }

    const NOT_ORPHANED: &str = "vta/webvh/servers/retire-orphan:notOrphaned";

    /// VTI-KEY-226: a DID created and handed over after the backup this VTA was
    /// restored from: neither its log nor the hand-over is here, and its slot
    /// is still listed. The operator records the owner again, and the slot is
    /// that owner's.
    #[tokio::test]
    async fn vti_key_226_a_did_not_held_here_can_be_another_partys() {
        use vta_sdk::protocols::did_management::servers::OTHER_OWNER_EXT;
        let mut h = H::new().await;
        let host = super::super::retire::hosted(&mut h).await;
        let sa = Caller::super_admin();
        let theirs = "did:webvh:QmAfter:webvh-host.test:after";
        host.list_slot("after", Some(theirs));
        let r = hand_over(&h, theirs).await.unwrap();
        assert_eq!((r.did.as_str(), r.row.owner.other()), (theirs, Some(OTHER)));
        assert!(h.audit_text().await.contains(theirs));

        let b = reconcile(&h, &sa).await;
        let marked = &b["payload"]["ext"][OTHER_OWNER_EXT][0];
        assert_eq!(marked["did"], theirs, "{b}");
        let b = retire_orphan(&h, &sa, "after").await;
        assert_eq!(b["payload"]["details"]["reason"], NOT_ORPHANED, "{b}");
        assert!(message(&b).contains(OTHER), "{b}");
        assert_eq!(host.deletes(), 0);

        // A wrong correction can itself be corrected.
        holder_record::set_owner(
            stores(&h),
            None,
            theirs,
            Owner::ThisVta,
            by_operator("typo"),
        )
        .await
        .unwrap();
        assert!(
            holder_record::list(stores(&h)).await.unwrap().is_empty(),
            "nothing is left on record"
        );
    }

    /// A DID this VTA holds is no orphan where a record names no server, as a
    /// restore of another identity leaves it, or another one. The report says
    /// so and `retire-orphan` refuses; attached again, it is in both.
    #[tokio::test]
    async fn a_did_held_here_is_no_orphan_whatever_server_it_names() {
        use vta_sdk::protocols::did_management::servers::HELD_HERE_EXT;
        use vta_webvh::webvh_store;
        let mut h = H::new().await;
        let host = super::super::retire::hosted(&mut h).await;
        let sa = Caller::super_admin();
        let did = super::super::retire::create_hosted(&h, &sa).await;
        let webvh = &h.state.webvh_ks;
        let attached = webvh_store::get_did(webvh, &did).await.unwrap().unwrap();
        let slot = attached.mnemonic.clone();
        host.list_slot(&slot, Some(&did));
        assert_eq!(reconcile(&h, &sa).await["payload"]["inBoth"], 1);
        for (server, named) in [("serverless", None), ("older-host", Some("older-host"))] {
            let mut record = attached.clone();
            record.server_id = server.into();
            record.mnemonic = String::new();
            webvh_store::store_did(webvh, &record).await.unwrap();

            let b = reconcile(&h, &sa).await;
            assert_eq!(b["payload"]["hostOnly"][0]["slotId"], slot, "{b}");
            let marked = &b["payload"]["ext"][HELD_HERE_EXT][0];
            assert_eq!(marked["slotId"], slot, "{b}");
            assert_eq!(marked["did"], did, "{b}");
            assert_eq!(marked["serverId"].as_str(), named, "{b}");

            let b = retire_orphan(&h, &sa, &slot).await;
            assert_eq!(b["payload"]["details"]["reason"], NOT_ORPHANED, "{b}");
            assert!(message(&b).contains("this VTA holds"), "{b}");
            assert_eq!(host.deletes(), 0);
        }
        // Handed over as well, it is its owner's before it is ours.
        hand_over(&h, &did).await.unwrap();
        let b = retire_orphan(&h, &sa, &slot).await;
        assert_eq!(b["payload"]["details"]["reason"], NOT_ORPHANED, "{b}");
        assert!(message(&b).contains(OTHER), "{b}");
        let b = reconcile(&h, &sa).await;
        assert_eq!(b["payload"]["ext"].as_object().unwrap().len(), 1, "{b}");
    }

    /// After a restore, a slot reserved since the backup is not known to be an
    /// orphan: the report says so and `retire-orphan` refuses, for a slot with a
    /// DID and one without, until an operator ends the protection. A slot from
    /// before the backup is retired as ever.
    #[tokio::test]
    async fn a_slot_newer_than_the_restored_backup_is_not_retired() {
        use crate::operations::did_webvh::end_restore_protection;
        use vta_sdk::protocols::did_management::servers::AFTER_BACKUP_EXT;
        use vta_support::restore_gap;
        let mut h = H::new().await;
        let host = super::super::retire::hosted(&mut h).await;
        let sa = Caller::super_admin();
        let webvh = &h.state.webvh_ks;
        let theirs = "did:webvh:QmAfter:webvh-host.test:after";
        for (slot, did, at) in [
            ("before", None, "2026-03-01T00:00:00Z"),
            ("skewed", None, "2026-03-09T23:00:00Z"),
            ("after", Some(theirs), "2026-03-11T00:00:00Z"),
            ("reserved", None, "2026-03-12T00:00:00Z"),
        ] {
            host.list_slot(slot, did);
            host.slot_created(slot, at);
        }
        let b = reconcile(&h, &sa).await;
        assert!(b["payload"].get("ext").is_none(), "nothing restored: {b}");
        assert!(
            end_restore_protection(webvh, &h.state.audit_sink, &by_operator("x"))
                .await
                .is_err()
        );

        let backup = "2026-03-10T00:00:00Z";
        restore_gap::widen(webvh, Some(affinidi_time::parse_rfc3339(backup).unwrap()))
            .await
            .unwrap();
        let b = reconcile(&h, &sa).await;
        assert_eq!(b["payload"]["hostOnly"].as_array().unwrap().len(), 4, "{b}");
        let marked = b["payload"]["ext"][AFTER_BACKUP_EXT].as_array().unwrap();
        let slots: Vec<_> = marked
            .iter()
            .map(|m| m["slotId"].as_str().unwrap())
            .collect();
        assert_eq!(slots, ["after", "reserved", "skewed"], "{b}");
        assert!(
            marked[0]["backupAt"]
                .as_str()
                .unwrap()
                .starts_with("2026-03-10")
                && marked[0]["createdAt"]
                    .as_str()
                    .unwrap()
                    .starts_with("2026-03-11"),
            "{b}"
        );
        for slot in slots {
            let b = retire_orphan(&h, &sa, slot).await;
            assert_eq!(b["payload"]["details"]["reason"], NOT_ORPHANED, "{b}");
            assert!(message(&b).contains("end-restore-protection"), "{b}");
        }
        assert_eq!(host.deletes(), 0);
        let b = retire_orphan(&h, &sa, "before").await;
        assert_eq!(b["payload"]["retired"], true, "{b}");

        // Known to be another party's, it is reported as that alone, and stays
        // so when the protection ends.
        hand_over(&h, theirs).await.unwrap();
        let b = reconcile(&h, &sa).await;
        assert_eq!(
            b["payload"]["ext"][AFTER_BACKUP_EXT]
                .as_array()
                .unwrap()
                .len(),
            2,
            "{b}"
        );
        end_restore_protection(webvh, &h.state.audit_sink, &by_operator("all looked at"))
            .await
            .unwrap();
        assert!(h.audit_text().await.contains("all looked at"));
        let b = retire_orphan(&h, &sa, "reserved").await;
        assert_eq!(b["payload"]["retired"], true, "{b}");
        let b = retire_orphan(&h, &sa, "after").await;
        assert!(message(&b).contains(OTHER), "{b}");
        assert_eq!(host.deletes(), 2);

        // A backup that does not say when it was made: any slot may be newer.
        restore_gap::widen(webvh, None).await.unwrap();
        let b = retire_orphan(&h, &sa, "before").await;
        assert_eq!(b["payload"]["details"]["reason"], NOT_ORPHANED, "{b}");
        // A row that does not read refuses too, and can be ended.
        webvh
            .insert_raw("restored:gap", b"{bad".to_vec())
            .await
            .unwrap();
        let b = retire_orphan(&h, &sa, "before").await;
        assert!(b["payload"].get("retired").is_none(), "{b}");
        assert_eq!(host.deletes(), 2);
        end_restore_protection(webvh, &h.state.audit_sink, &by_operator("x"))
            .await
            .unwrap();
        let b = retire_orphan(&h, &sa, "before").await;
        assert_eq!(b["payload"]["retired"], true, "{b}");
    }

    /// Registering an imported log with `force` may replace a newer one of the
    /// party that signs it: whoever asked for it is told.
    #[tokio::test]
    async fn a_forced_registration_of_an_imported_log_warns() {
        use vta_sdk::protocols::did_management::servers::WARNINGS_EXT;
        for (imported, force) in [(true, true), (true, false), (false, true)] {
            let mut h = H::new().await;
            let _host = super::super::retire::hosted(&mut h).await;
            let sa = Caller::super_admin();
            let did = h.level_one().await;
            if imported {
                holder_record::record_imported(&h.state.webvh_ks, &did)
                    .await
                    .unwrap();
            }
            let doc = doc_with(
                &sa.auth.did,
                vta_sdk::trust_tasks::TASK_WEBVH_DIDS_REGISTER_WITH_SERVER_1_0,
                json!({ "did": did, "serverId": "stub-host", "force": force }),
            );
            let b = body(
                &crate::trust_tasks::webvh::handle_dids_register_with_server(
                    &h.state, &sa.auth, doc,
                )
                .await,
            );
            assert_eq!(b["payload"]["serverId"], "stub-host", "{b}");
            let warned = b["payload"]["ext"][WARNINGS_EXT][0]
                .as_str()
                .is_some_and(|w| w.contains("set-owner"));
            assert_eq!(warned, imported && force, "{b}");
            assert_eq!(b["payload"].get("ext").is_some(), warned, "{b}");
        }
    }

    /// VTI-KEY-226: a DID handed over is not an orphan on its host once this
    /// VTA forgets its log. `servers/retire-orphan` never removes it, whether
    /// or not the host names the DID, and the reconcile report says whose it is.
    #[tokio::test]
    async fn vti_key_226_a_slot_of_a_did_owned_elsewhere_is_not_an_orphan() {
        use crate::operations::did_webvh as ops;
        use vta_sdk::protocols::did_management::servers::OTHER_OWNER_EXT;
        let mut h = H::new().await;
        let host = super::super::retire::hosted(&mut h).await;
        let sa = Caller::super_admin();
        let did = super::super::retire::create_hosted(&h, &sa).await;
        let slot = vta_webvh::webvh_store::get_did(&h.state.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap()
            .mnemonic;
        hand_over(&h, &did).await.unwrap();
        let resolver = h.state.did_resolver.as_ref().unwrap();
        let deps = ops::WebvhDeps::from_app_state(&h.state, resolver);
        let forget = ops::DeleteDidOptions::local_only();
        ops::delete_did_webvh_with(&deps, &sa.auth, &did, None, "test", forget)
            .await
            .unwrap();

        let retire = |slot: String| {
            let (h, sa) = (&h, &sa);
            async move { retire_orphan(h, sa, &slot).await }
        };
        for named in [None, Some(did.as_str())] {
            host.list_slot(&slot, named);
            let b = retire(slot.clone()).await;
            let details = &b["payload"]["details"];
            assert_eq!(
                details["reason"], "vta/webvh/servers/retire-orphan:notOrphaned",
                "{b}"
            );
            assert!(message(&b).contains(OTHER), "{b}");
            assert_eq!(host.deletes(), 0);

            let b = reconcile(&h, &sa).await;
            let marked = &b["payload"]["ext"][OTHER_OWNER_EXT][0];
            assert_eq!(marked["slotId"], slot, "{b}");
            assert_eq!(marked["did"], did, "{b}");
            assert_eq!(marked["namedByHost"], named.is_some(), "{b}");
        }
        // Another slot is retired as before.
        host.list_slot("empty", None);
        let b = retire("empty".into()).await;
        assert_eq!(b["payload"]["retired"], true, "{b}");
        assert_eq!(host.deletes(), 1);
        // Handed back, which can be recorded without a log here.
        holder_record::set_owner(stores(&h), None, &did, Owner::ThisVta, by_operator("back"))
            .await
            .unwrap();
        let b = retire(slot).await;
        assert_eq!(b["payload"]["retired"], true, "{b}");
    }

    /// VTI-KEY-226: a deactivation kept here but not yet published ends the
    /// DID for whoever owns it, so it is not handed over, and one handed over
    /// all the same is not published.
    #[tokio::test]
    async fn vti_key_226_a_pending_deactivation_and_a_hand_over_exclude_each_other() {
        use crate::operations::did_webvh as ops;
        let mut h = H::new().await;
        let host = super::super::retire::hosted(&mut h).await;
        let sa = Caller::super_admin();
        let did = h.level_one().await;
        let vta_did = h.state.config.read().await.vta_did.clone();
        let resolver = h.state.did_resolver.as_ref().unwrap();
        let deps = ops::WebvhDeps::from_app_state(&h.state, resolver);
        let params = ops::RegisterDidWithServerParams {
            did: did.clone(),
            server_id: "stub-host".into(),
            force: false,
            domain: None,
            admission: None,
            referral: None,
        };
        ops::register_did_with_server(&deps, &sa.auth, params, vta_did.as_deref(), "test")
            .await
            .unwrap();
        let slot = vta_webvh::webvh_store::get_did(&h.state.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap()
            .mnemonic;
        ops::deactivation::deactivate(&deps, &did, &sa.auth.did, "test")
            .await
            .unwrap();
        let refused = hand_over(&h, &did).await.unwrap_err();
        assert!(refused.to_string().contains("deactivated"), "{refused}");

        let row = holder_record::Row {
            owner: Owner::Vta(OTHER.into()),
            ..Default::default()
        };
        let key = format!("{}{did}", holder_record::HOLDER_PREFIX);
        h.state.webvh_ks.insert(key.clone(), &row).await.unwrap();
        let publish = || ops::deactivation::publish_deactivation(&deps, vta_did.as_deref(), &did);
        assert!(publish().await.unwrap_err().to_string().contains(OTHER));
        let ended = |host: &vta_test_support::StubWebvhHost| {
            host.served_log(&slot)
                .is_some_and(|log| log.contains("\"deactivated\":true"))
        };
        assert!(!ended(&host));
        h.state.webvh_ks.remove(key).await.unwrap();
        publish().await.unwrap();
        assert!(ended(&host));
    }

    /// A credential's name given to another entry names another holder: both
    /// stay on record, and clearing one leaves the other.
    #[tokio::test]
    async fn a_credential_name_used_again_is_another_holder() {
        let h = H::new().await;
        let did = "did:webvh:QmHeld:held.example";
        let acl = &h.state.acl_ks;
        let (name, moved_to) = ("did:key:z6MkA", "did:key:z6MkB");
        let entry = |id: &str| {
            let mut e = vti_common::acl::AclEntry::new(name, Role::Admin, "did:key:z6MkRoot")
                .with_contexts(vec!["ctx".into()]);
            e.entry_id = Some(id.into());
            e
        };
        let take =
            || holder_record::record_taken(&h.state.webvh_ks, acl, did, Some(name), None, "x");
        vti_common::acl::store_acl_entry(acl, &entry("first"))
            .await
            .unwrap();
        take().await.unwrap();
        let (mut moved, bytes) = vti_common::acl::get_acl_entry_with_bytes(acl, name)
            .await
            .unwrap()
            .unwrap();
        moved.did = moved_to.into();
        vti_common::acl::move_acl_entry_if_unchanged(acl, name, bytes, &moved)
            .await
            .unwrap();
        vti_common::acl::store_acl_entry(acl, &entry("second"))
            .await
            .unwrap();
        take().await.unwrap();
        take().await.unwrap();
        let shown = |r: holder_record::HolderRecord| -> Vec<String> {
            r.row
                .taken
                .into_iter()
                .filter_map(|t| t.credential)
                .collect()
        };
        let r = holder_record::read(stores(&h), did).await.unwrap();
        assert_eq!(shown(r), [moved_to, name]);
        let r = holder_record::clear(stores(&h), did, Some(name), by_operator("gone"))
            .await
            .unwrap();
        assert_eq!(shown(r), [moved_to]);
    }
}

/// A level-2 (key-role) identity as the mediator this VTA connects through: the
/// hybrid profile, which `vta/dids/update` refuses there, is made offline
/// (`vta did-mgmt dids edit`).
#[cfg(feature = "cli-synthesis")]
mod offline_profile {
    use super::*;
    use crate::operations::did_webvh::key_role_append::AppendDeps;
    use crate::operations::did_webvh::key_role_reconcile::{Reconciled, reconcile_stalled};
    use crate::operations::did_webvh::key_roles_update::OfflineProfile;
    use crate::operations::dids::DidStores;

    const ADD_1_4: &str = "https://trusttasks.org/spec/vta/dids/keys/add/1.4";
    const UPDATE_1_2: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_2;
    const VOUCHED: &str = "did.webvh.pq_hybrid_vouched";

    fn cli() -> AuthClaims {
        AuthClaims::unsafe_local_cli_super_admin("webvh")
    }

    fn deps<'a>(h: &'a H, config: &'a crate::config::AppConfig) -> AppendDeps<'a> {
        AppendDeps::from_app_state(&h.state, config, h.state.did_resolver.as_ref().unwrap())
    }

    async fn preview(h: &H, did: &str, on: bool) -> Result<OfflineProfile, String> {
        let config = h.state.config.read().await.clone();
        let stores = DidStores::from_state(&h.state);
        OfflineProfile::preview(&deps(h, &config), stores, &cli(), did, on, None)
            .await
            .map_err(|e| e.to_string())
    }

    async fn apply(h: &H, change: &OfflineProfile) -> Result<Value, String> {
        let config = h.state.config.read().await.clone();
        let stores = DidStores::from_state(&h.state);
        let done = change.apply(&deps(h, &config), stores, &cli()).await;
        done.map_err(|e| e.to_string())
    }

    async fn update(h: &H, sa: &Caller, payload: Value) -> Value {
        let doc = doc_with(&sa.auth.did, UPDATE_1_2, payload);
        body(&crate::trust_tasks::dids_update::handle_update(&h.state, &sa.auth, doc).await)
    }

    async fn add_ml_kem(h: &H, sa: &Caller, did: &str) {
        let add = json!({ "did": did, "role": "messaging", "keyType": "mlkem1024" });
        h.through(sa, acknowledged(add), |p| async move {
            let doc = doc_with(&sa.auth.did, ADD_1_4, p);
            body(&crate::trust_tasks::dids_keys_add::handle_keys_add(&h.state, &sa.auth, doc).await)
        })
        .await;
    }

    async fn advertises(h: &H, did: &str) -> bool {
        holder_guard::advertises_pq_hybrid(&h.head(did).await.document)
    }

    /// Step by step from level 1: raised, made the mediator, the key listed online
    /// with the acknowledgement, the profile refused online and advertised offline
    /// — and taken back the same way.
    #[tokio::test]
    async fn vti_key_231_a_level_two_mediator_gets_the_profile_from_level_one_and_back() {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let did = h.level_one().await;
        let mut document = h.head(&did).await.document;
        document["service"] = json!([didcomm_service(&did)]);
        let with_service = json!({ "did": did, "document": document });
        let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, with_service).await;
        assert!(b["payload"]["code"].is_null(), "{b}");
        h.raise(&sa, &did).await;
        transport(&h, &did).await;

        // Nothing to advertise it with yet, and then listed, which is allowed online.
        let why = preview(&h, &did, true).await.unwrap_err();
        assert!(why.contains("lists no ML-KEM-1024"), "{why}");
        add_ml_kem(&h, &sa, &did).await;
        assert!(!advertises(&h, &did).await);

        // Online it is refused, whatever is acknowledged, naming the offline command.
        let at = h.head(&did).await.version_id;
        let mut hybrid = h.head(&did).await.document;
        assert!(vta_sdk::did_templates::set_pq_hybrid_accept(
            &mut hybrid,
            true
        ));
        let online = json!({ "did": did, "document": hybrid });
        let b = update(&h, &sa, acknowledged(online)).await;
        assert!(message(&b).contains("vta did-mgmt dids edit"), "{b}");

        // Offline: the preview changes nothing, and says what breaks for senders.
        let change = preview(&h, &did, true).await.unwrap();
        let said = change.consequence();
        for part in [
            did.as_str(),
            "https://m.example",
            "none of these",
            "no proof",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert_eq!(h.head(&did).await.version_id, at);
        assert!(!h.audit_text().await.contains(VOUCHED));

        let done = apply(&h, &change).await.unwrap();
        assert_eq!(done["newVersionId"], h.head(&did).await.version_id);
        assert!(advertises(&h, &did).await);
        let audit = h.audit_text().await;
        assert_eq!(audit.matches(VOUCHED).count(), 1, "{audit}");
        assert!(audit.contains("vta-cli-offline"), "{audit}");
        // The plan is spent, and the profile is there already.
        assert!(apply(&h, &change).await.is_err());
        // The refusal is on record, and names the preview its vouched row points to.
        let preview_id = change.preview["previewId"].as_str().unwrap();
        let named = format!("previewId={preview_id} ");
        let refused = h
            .state
            .audit_ks
            .prefix_iter_raw("")
            .await
            .unwrap()
            .iter()
            .map(|(_, raw)| String::from_utf8_lossy(raw).into_owned())
            .filter(|row| row.contains("\"did.update\"") && row.contains(&named))
            .filter(|row| row.contains("denied") || row.contains("failure"))
            .count();
        assert_eq!(refused, 1);
        assert!(preview(&h, &did, true).await.is_err());

        // Each attempt to advertise is on record, the refused one too; taking the
        // profile back vouches for nothing.
        let vouched = h.audit_text().await.matches(VOUCHED).count();
        assert_eq!(vouched, 2);
        let back = preview(&h, &did, false).await.unwrap();
        assert!(back.consequence().contains("classically"));
        apply(&h, &back).await.unwrap();
        assert!(!advertises(&h, &did).await);
        assert_eq!(h.audit_text().await.matches(VOUCHED).count(), vouched);
        // Only the profile went: the key is still listed.
        let document = h.head(&did).await.document;
        assert_eq!(
            vta_sdk::did_templates::ml_kem_key_agreement_ids(&document).len(),
            1
        );
    }

    /// Only the offline command's own principal may, and never for the VTA's own DID.
    #[tokio::test]
    async fn the_offline_profile_is_the_local_operators_alone() {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let (did, at) = h.create(&sa).await;
        let config = h.state.config.read().await.clone();
        let stores = DidStores::from_state(&h.state);
        let by_admin =
            OfflineProfile::preview(&deps(&h, &config), stores, &sa.auth, &did, true, None).await;
        assert!(by_admin.is_err());
        h.state.config.write().await.vta_did = Some(did.clone());
        let why = preview(&h, &did, true).await.unwrap_err();
        assert!(why.contains("own DID"), "{why}");
        assert_eq!(h.head(&did).await.version_id, at);
    }

    /// The host could not be reached offline: the signed entry waits, and the VTA
    /// publishes that very entry after its start.
    #[tokio::test]
    async fn the_vta_publishes_the_waiting_entry_after_its_start() {
        let mut h = H::new().await;
        let host = super::super::retire::hosted(&mut h).await;
        let sa = Caller::super_admin();
        let did = super::super::retire::create_hosted(&h, &sa).await;
        let mut document = h.head(&did).await.document;
        document["service"]
            .as_array_mut()
            .unwrap()
            .push(didcomm_service(&did));
        let with_service = json!({ "did": did, "document": document });
        let sa_ref = &sa;
        h.through(&sa, with_service, |p| update(&h, sa_ref, p))
            .await;
        transport(&h, &did).await;
        add_ml_kem(&h, &sa, &did).await;
        let before = h.head(&did).await;

        let change = preview(&h, &did, true).await.unwrap();
        host.fail_next_publishes(1);
        apply(&h, &change).await.unwrap_err();
        let config = h.state.config.read().await.clone();
        assert!(change.waits(&deps(&h, &config), &cli()).await.unwrap());
        let served = || host.served_version(&before.record.mnemonic);
        assert_eq!(served().as_deref(), Some(before.version_id.as_str()));
        assert!(!advertises(&h, &did).await);
        let preview_id = change.preview["previewId"].as_str().unwrap().to_string();
        let plan = h.plans().get(&preview_id).await.unwrap().unwrap();
        let entry = plan.prepared.expect("the signed entry")["versionId"].clone();

        // What the VTA runs shortly after its start and then every minute, once the
        // offline command's hold on the plan has lapsed.
        let later = || affinidi_time::unix_seconds(crate::clock::now()) + 600;
        let done = reconcile_stalled(&deps(&h, &config), &later).await.unwrap();
        let version_id = entry.as_str().unwrap().to_string();
        assert_eq!(
            done,
            vec![(preview_id, Reconciled::Completed { version_id })]
        );
        assert_eq!(served().as_deref(), entry.as_str());
        assert_eq!(h.head(&did).await.version_id, entry);
        assert!(advertises(&h, &did).await);
        assert!(!change.waits(&deps(&h, &config), &cli()).await.unwrap());
    }
}

/// The `did.keys.holder_break` rows of a change that is applied, refused or
/// interrupted.
mod holder_break_rows {
    use super::*;
    use crate::operations::did_webvh::key_role_append::AppendDeps;
    use crate::operations::did_webvh::key_role_reconcile::{Reconciled, reconcile_stalled};

    /// The keyspace's audit trail, refusing holder-break rows of one outcome.
    struct Refusing {
        outcome: &'static str,
        inner: vta_audit::KeyspaceAuditSink,
    }

    #[async_trait::async_trait]
    impl vta_audit::AuditSink for Refusing {
        async fn record(&self, entry: &AuditLogEntry) -> Result<(), AppError> {
            if entry.action == holder_guard::HOLDER_BREAK_ACTION && entry.outcome == self.outcome {
                return Err(AppError::Internal("audit down".into()));
            }
            self.inner.record(entry).await
        }
    }

    pub(super) fn refuse(h: &mut H, outcome: &'static str) {
        let inner = vta_audit::KeyspaceAuditSink::new(h.state.audit_ks.clone());
        h.state.audit_sink = std::sync::Arc::new(Refusing { outcome, inner });
    }

    fn write(h: &mut H) {
        let sink = vta_audit::KeyspaceAuditSink::new(h.state.audit_ks.clone());
        h.state.audit_sink = std::sync::Arc::new(sink);
    }

    /// A held level-2 identity and the approved, acknowledged retirement of its
    /// second operational key, ready to be applied.
    async fn approved_retirement(h: &H, sa: &Caller, hosted: bool) -> (String, Value) {
        let did = match hosted {
            true => super::super::retire::create_hosted(h, sa).await,
            false => h.create(sa).await.0,
        };
        let added = added_operational(h, sa, &did).await;
        provisioned(h, &did).await;
        let mut apply = acknowledged(json!({
            "did": did, "verificationMethod": added, "role": "operational",
        }));
        let b = call_as(h, sa, RETIRE, apply.clone()).await;
        let id = b.pointer("/payload/expects/0/hint/preview/previewId");
        apply["previewId"] = id.unwrap_or_else(|| panic!("{b}")).clone();
        let held = call_as(h, sa, RETIRE, apply.clone()).await;
        h.approve(sa, &held).await;
        assert_eq!(holder_breaks(h).await, NONE, "nothing is applied yet");
        (did, apply)
    }

    /// No break without its row: where it cannot be written nothing is signed or
    /// committed, and the same request goes through once it can.
    #[tokio::test]
    async fn a_break_that_cannot_be_recorded_is_not_made() {
        let mut h = H::new().await;
        let sa = Caller::super_admin();
        let (did, retire) = approved_retirement(&h, &sa, false).await;
        let one = h.level_one().await;
        provisioned(&h, &one).await;
        let rotate = acknowledged(json!({ "did": one }));
        let list = typed(json!({ "did": one, "mlKem1024KeyAgreement": true }));

        refuse(&mut h, "pending");
        let changes = [
            (&did, RETIRE, retire),
            (&one, ROTATE_KEYS, rotate),
            (&one, WEBVH_UPDATE_1_5, list),
        ];
        for (did, task, payload) in &changes {
            let before = h.head(did).await.version_id;
            let b = call_as(&h, &sa, task, payload.clone()).await;
            assert_eq!(super::super::code(&b), "taskFailed", "{task}: {b}");
            let said = message(&b);
            assert!(said.contains("nothing was changed"), "{task}: {b}");
            assert!(said.contains("audit trail"), "{task}: {b}");
            assert_eq!(h.head(did).await.version_id, before, "{task}");
        }
        assert!(!holder_breaks(&h).await.contains(&"success".to_string()));

        write(&mut h);
        for (did, task, payload) in &changes {
            let before = h.head(did).await.version_id;
            let b = call_as(&h, &sa, task, payload.clone()).await;
            assert!(b["payload"]["code"].is_null(), "{task}: {b}");
            assert_ne!(h.head(did).await.version_id, before, "{task}");
        }
    }

    /// What has happened cannot be withheld: where only its outcome cannot be
    /// written, the change is applied and the `pending` row stands.
    #[tokio::test]
    async fn an_outcome_that_cannot_be_recorded_leaves_the_pending_row() {
        let mut h = H::new().await;
        let sa = Caller::super_admin();
        let (did, retire) = approved_retirement(&h, &sa, false).await;
        let one = h.level_one().await;
        provisioned(&h, &one).await;
        refuse(&mut h, "success");
        for (did, task, payload) in [
            (&did, RETIRE, retire),
            (&one, ROTATE_KEYS, acknowledged(json!({ "did": one }))),
        ] {
            let before = h.head(did).await.version_id;
            let b = call_as(&h, &sa, task, payload).await;
            assert!(b["payload"]["code"].is_null(), "{task}: {b}");
            assert_ne!(h.head(did).await.version_id, before, "{task}");
        }
        assert_eq!(holder_breaks(&h).await, ["pending", "pending"]);
    }

    /// An acknowledged request that is refused is a failure, not a break: a
    /// plan the identity moved past, and an update for another version.
    #[tokio::test]
    async fn a_refused_attempt_is_recorded_as_one() {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let (did, retire) = approved_retirement(&h, &sa, false).await;
        h.add(
            &sa,
            acknowledged(json!({ "did": did, "role": "messaging", "keyType": "x25519" })),
        )
        .await;
        assert_eq!(holder_breaks(&h).await, APPLIED);
        let before = h.head(&did).await.version_id;
        let b = call_as(&h, &sa, RETIRE, retire).await;
        assert!(!b["payload"]["code"].is_null(), "{b}");
        assert_eq!(h.head(&did).await.version_id, before);
        assert_eq!(
            holder_breaks(&h).await,
            ["failure", "pending", "success"],
            "{b}"
        );

        let h = H::new().await;
        let one = h.level_one().await;
        provisioned(&h, &one).await;
        let list = typed(json!({
            "did": one, "mlKem1024KeyAgreement": true, "expectedVersionId": "9-QmElsewhere",
        }));
        let b = call_as(&h, &sa, WEBVH_UPDATE_1_5, list).await;
        assert!(!b["payload"]["code"].is_null(), "{b}");
        assert_eq!(holder_breaks(&h).await, ["failure"]);
        let rows = holder_break_rows(&h).await;
        assert!(
            rows[0]
                .detail
                .as_deref()
                .is_some_and(|d| d.starts_with("not applied: ")),
            "{rows:?}"
        );
    }

    /// Where the host cannot be reached nobody knows yet: the outcome is
    /// recorded by the reconciler that finishes the change.
    #[tokio::test]
    async fn the_reconciler_records_the_outcome_of_a_change_it_finishes() {
        let mut h = H::new().await;
        let host = super::super::retire::hosted(&mut h).await;
        let sa = Caller::super_admin();
        let (did, retire) = approved_retirement(&h, &sa, true).await;
        let before = h.head(&did).await.version_id;
        host.fail_next_publishes(1);
        let b = call_as(&h, &sa, RETIRE, retire).await;
        assert!(!b["payload"]["code"].is_null(), "{b}");
        assert_eq!(h.head(&did).await.version_id, before);
        assert_eq!(holder_breaks(&h).await, ["pending"], "{b}");

        let config = h.state.config.read().await.clone();
        let resolver = h.state.did_resolver.as_ref().unwrap();
        let deps = AppendDeps::from_app_state(&h.state, &config, resolver);
        let later = || affinidi_time::unix_seconds(crate::clock::now()) + 600;
        let done = reconcile_stalled(&deps, &later).await.unwrap();
        assert!(
            matches!(done.first(), Some((_, Reconciled::Completed { .. }))),
            "{done:?}"
        );
        assert_ne!(h.head(&did).await.version_id, before);
        assert_eq!(holder_breaks(&h).await, APPLIED);
        let kept = h.state.dids_plans_ks.prefix_keys(b"hbrk:".to_vec()).await;
        assert!(kept.unwrap().is_empty(), "its outcome is recorded");
    }
}

/// A key added to a held identity waits for a present person like any other: until
/// one has approved it nothing is broken, however often it is sent, so no row
/// says so.
#[tokio::test]
async fn an_acknowledged_addition_nobody_approved_is_no_break() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let (did, at) = h.create(&sa).await;
    provisioned(&h, &did).await;
    let mut add = acknowledged(json!({
        "did": did, "role": "operational", "keyType": "ed25519",
    }));
    let send = async |payload: Value| {
        let doc = doc_with(&sa.auth.did, ADD, payload);
        body(&crate::trust_tasks::dids_keys_add::handle_keys_add(&h.state, &sa.auth, doc).await)
    };
    let b = send(add.clone()).await;
    let id = b.pointer("/payload/expects/0/hint/preview/previewId");
    add["previewId"] = id.unwrap_or_else(|| panic!("{b}")).clone();
    for _ in 0..2 {
        let b = send(add.clone()).await;
        assert!(b["payload"]["expects"].is_array(), "it waits: {b}");
        assert_eq!(h.head(&did).await.version_id, at);
        assert_eq!(holder_breaks(&h).await, NONE, "{b}");
    }
}

/// A level-1 identity as the mediator this VTA connects through: its raise to
/// level 2, refused online, is made offline (`vta did-mgmt dids upgrade`).
#[cfg(feature = "cli-synthesis")]
mod offline_raise {
    use super::*;
    use crate::operations::did_webvh::key_role_append::AppendDeps;
    use crate::operations::did_webvh::key_role_reconcile::{Reconciled, reconcile_stalled};
    use crate::operations::did_webvh::offline_key_change::{OfflineRaise, waiting};
    use crate::operations::dids::DidStores;
    use crate::operations::key_custody::key_out_of_force;

    fn cli() -> AuthClaims {
        AuthClaims::unsafe_local_cli_super_admin("webvh")
    }

    fn deps<'a>(h: &'a H, config: &'a crate::config::AppConfig) -> AppendDeps<'a> {
        AppendDeps::from_app_state(&h.state, config, h.state.did_resolver.as_ref().unwrap())
    }

    async fn preview_as(h: &H, auth: &AuthClaims, did: &str) -> Result<OfflineRaise, String> {
        let config = h.state.config.read().await.clone();
        let stores = DidStores::from_state(&h.state);
        OfflineRaise::preview(&deps(h, &config), stores, auth, did, false)
            .await
            .map_err(|e| e.to_string())
    }

    async fn preview(h: &H, did: &str) -> Result<OfflineRaise, String> {
        preview_as(h, &cli(), did).await
    }

    async fn apply(h: &H, raise: &OfflineRaise) -> Result<Value, String> {
        let config = h.state.config.read().await.clone();
        let stores = DidStores::from_state(&h.state);
        raise
            .apply(&deps(h, &config), stores, &cli())
            .await
            .map_err(|e| e.to_string())
    }

    /// What the VTA runs `secs` from now, after its start.
    async fn reconcile(h: &H, secs: i64) -> Vec<(String, Reconciled)> {
        let config = h.state.config.read().await.clone();
        let later = || affinidi_time::unix_seconds(crate::clock::now()) + secs;
        reconcile_stalled(&deps(h, &config), &later).await.unwrap()
    }

    fn level(document: &Value) -> usize {
        role_ids(document, "operational").len()
    }

    /// A level-1 identity on the stub hosting service, the mediator of this VTA.
    async fn hosted_mediator(h: &mut H) -> (vta_test_support::StubWebvhHost, String) {
        let host = super::super::retire::hosted(h).await;
        let did = h.level_one_on(Some(super::super::retire::HOST_ID)).await;
        transport(h, &did).await;
        (host, did)
    }

    fn preview_id(raise: &OfflineRaise) -> String {
        raise.preview["previewId"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn vti_key_231_the_connected_mediator_is_raised_offline() {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let did = h.level_one().await;
        transport(&h, &did).await;
        let online = typed(json!({ "did": did, "toLevel": 2, "previousKeys": "retire" }));
        let b = call_as(&h, &sa, UPGRADE_1_5, online).await;
        declared(&b, "vta/dids:wouldStrandTransport");
        assert!(message(&b).contains("vta did-mgmt dids upgrade"), "{b}");

        let before = h.head(&did).await;
        let old = before.document["authentication"][0].clone();
        let raise = preview(&h, &did).await.unwrap();
        assert!(!raise.resumes);
        assert_eq!(h.head(&did).await.version_id, before.version_id);
        assert_eq!(holder_breaks(&h).await, NONE, "a preview breaks nothing");

        let done = apply(&h, &raise).await.unwrap();
        let after = h.head(&did).await;
        assert_eq!(done["newVersionId"], after.version_id);
        assert_eq!(after.document, raise.preview["document"]);
        assert_eq!(level(&after.document), 1);
        let old = old.as_str().unwrap();
        assert!(key_out_of_force(&h.state.keys_ks, old).await.is_some());
        let audit = h.audit_text().await;
        assert_eq!(holder_breaks(&h).await, APPLIED);
        assert!(audit.contains("did.upgrade") && audit.contains("vta-cli-offline"));
        for row in holder_break_rows(&h).await {
            assert_eq!(row.actor, cli().did);
            assert_eq!(row.channel.as_deref(), Some("vta-cli-offline"));
            let detail = row.detail.unwrap_or_default();
            assert!(detail.contains(&preview_id(&raise)), "{detail}");
            assert!(
                detail.contains("the mediator this VTA connects"),
                "{detail}"
            );
        }
        assert!(waiting(&h.state.dids_plans_ks).await.unwrap().is_empty());
        // At level 2 there is nothing left to raise.
        assert!(preview(&h, &did).await.is_err());
    }

    /// Only the local operator, only for that mediator, and never for the
    /// VTA's own DID.
    #[tokio::test]
    async fn the_offline_raise_is_for_the_connected_mediator_alone() {
        let h = H::new().await;
        let sa = Caller::super_admin();
        let did = h.level_one().await;
        let why = preview(&h, &did).await.unwrap_err();
        assert!(why.contains("pnm did-mgmt dids upgrade"), "{why}");
        transport(&h, &did).await;
        let why = preview_as(&h, &sa.auth, &did).await.unwrap_err();
        assert!(why.contains("offline command"), "{why}");
        h.state.config.write().await.vta_did = Some(did.clone());
        assert!(preview(&h, &did).await.is_err());
        assert_eq!(holder_breaks(&h).await, NONE);
    }

    /// A host that is away, or not at this VTA's version, refuses the raise
    /// before anything is minted, signed or audited as done.
    #[tokio::test]
    async fn a_host_that_is_away_refuses_the_raise_before_it_is_signed() {
        let mut h = H::new().await;
        let (host, did) = hosted_mediator(&mut h).await;
        let raise = preview(&h, &did).await.unwrap();
        let keys = h.state.keys_ks.prefix_keys("").await.unwrap().len();
        let before = h.head(&did).await;
        drop(host);

        let why = apply(&h, &raise).await.unwrap_err();
        assert!(why.contains("did not answer"), "{why}");
        // What the operator can do about it: the host cannot check a
        // signature by a DID whose document the stopped VTA serves.
        assert!(why.contains("did-mgmt dids get-log"), "{why}");
        let why = preview(&h, &did).await.unwrap_err();
        assert!(why.contains("Nothing was changed"), "{why}");
        assert_eq!(h.state.keys_ks.prefix_keys("").await.unwrap().len(), keys);
        assert_eq!(h.head(&did).await.version_id, before.version_id);
        assert_eq!(holder_breaks(&h).await, NONE);
        let plan = h.plans().get(&preview_id(&raise)).await.unwrap().unwrap();
        assert!(!plan.holds_signed_entry());
    }

    /// The publish failed after the entry was signed: a started VTA keeps the
    /// entry, sends nothing and hands out no key it removes, and the command run
    /// again publishes that very entry.
    #[tokio::test]
    async fn an_interrupted_raise_waits_for_the_command_and_is_finished_by_it() {
        let mut h = H::new().await;
        let (host, did) = hosted_mediator(&mut h).await;
        let before = h.head(&did).await;
        let old = before.document["authentication"][0].as_str().unwrap();
        let served = || host.served_version(&before.record.mnemonic);

        let raise = preview(&h, &did).await.unwrap();
        host.fail_next_publishes(1);
        apply(&h, &raise).await.unwrap_err();
        assert_eq!(holder_breaks(&h).await, ["pending"]);
        let config = h.state.config.read().await.clone();
        assert!(raise.waits(&deps(&h, &config)).await.unwrap());
        let plan = h.plans().get(&preview_id(&raise)).await.unwrap().unwrap();
        let entry = plan.prepared.expect("the signed entry")["versionId"].clone();

        for secs in [600, 1200] {
            let done = reconcile(&h, secs).await;
            assert!(
                matches!(done.as_slice(), [(_, Reconciled::ForOperator { .. })]),
                "{done:?}"
            );
        }
        assert_eq!(served().as_deref(), Some(before.version_id.as_str()));
        assert_eq!(h.head(&did).await.version_id, before.version_id);
        assert!(key_out_of_force(&h.state.keys_ks, old).await.is_some());
        let shown = waiting(&h.state.dids_plans_ks).await.unwrap();
        assert_eq!(shown.len(), 1);
        assert!(
            shown[0]
                .advice()
                .contains(&format!("vta did-mgmt dids upgrade --did {did}"))
        );

        // The same entry, whatever is asked for now.
        let again = OfflineRaise::preview(
            &deps(&h, &config),
            DidStores::from_state(&h.state),
            &cli(),
            &did,
            true,
        )
        .await
        .unwrap();
        assert!(again.resumes);
        assert_eq!(preview_id(&again), preview_id(&raise));
        assert!(again.held_for(&deps(&h, &config)).await.unwrap() > 0);
        let named = json!({ "previewId": preview_id(&raise) });
        super::super::retire::lapse_lease(&h, &named).await;
        assert_eq!(again.held_for(&deps(&h, &config)).await.unwrap(), 0);
        let done = apply(&h, &again).await.unwrap();
        assert_eq!(done["newVersionId"], entry);
        assert_eq!(served().as_deref(), entry.as_str());
        assert_eq!(h.head(&did).await.version_id, entry);
        assert_eq!(holder_breaks(&h).await, APPLIED, "one break, one pair");
        assert!(waiting(&h.state.dids_plans_ks).await.unwrap().is_empty());
        assert!(reconcile(&h, 1800).await.is_empty());
    }

    /// The host took the entry although the command was not told: the VTA
    /// records the change as done.
    #[tokio::test]
    async fn an_entry_the_host_serves_already_is_recorded_as_done() {
        let mut h = H::new().await;
        let (host, did) = hosted_mediator(&mut h).await;
        let before = h.head(&did).await;
        let raise = preview(&h, &did).await.unwrap();
        host.fail_next_publishes(1);
        apply(&h, &raise).await.unwrap_err();
        let plan = h.plans().get(&preview_id(&raise)).await.unwrap().unwrap();
        let entry = plan.prepared.expect("the signed entry");
        let log = format!(
            "{}\n{}\n",
            before.log.trim_end(),
            entry["logEntry"].as_str().unwrap()
        );
        host.serve_log_late(&before.record.mnemonic, &log);

        let version_id = entry["versionId"].as_str().unwrap().to_string();
        assert_eq!(
            reconcile(&h, 600).await,
            vec![(
                preview_id(&raise),
                Reconciled::Completed {
                    version_id: version_id.clone()
                }
            )]
        );
        assert_eq!(h.head(&did).await.version_id, version_id);
        assert_eq!(holder_breaks(&h).await, APPLIED);
    }

    /// Without its row nothing is signed, and the same preview goes through once
    /// it can be written.
    #[tokio::test]
    async fn an_offline_raise_that_cannot_be_recorded_is_not_made() {
        let mut h = H::new().await;
        let did = h.level_one().await;
        transport(&h, &did).await;
        let before = h.head(&did).await.version_id;
        let raise = preview(&h, &did).await.unwrap();
        let sink = h.state.audit_sink.clone();
        super::holder_break_rows::refuse(&mut h, "pending");
        let why = apply(&h, &raise).await.unwrap_err();
        assert!(why.contains("audit trail"), "{why}");
        assert_eq!(h.head(&did).await.version_id, before);
        let plan = h.plans().get(&preview_id(&raise)).await.unwrap().unwrap();
        assert!(!plan.holds_signed_entry());

        h.state.audit_sink = sink;
        apply(&h, &raise).await.unwrap();
        assert_ne!(h.head(&did).await.version_id, before);
    }

    /// What the running VTA refuses stays refused there: only the local command
    /// line answers for a holder, and never for a change that revokes.
    #[tokio::test]
    async fn only_the_offline_command_answers_for_a_holder() {
        use holder_guard::{Break, answered_offline};
        let h = H::new().await;
        let did = h.level_one().await;
        transport(&h, &did).await;
        let config = h.state.config.read().await.clone();
        let deps = deps(&h, &config);
        let planned = || Break::Planned {
            what: "a raise".into(),
            safe: String::new(),
        };
        let last = Break::LastKey {
            what: "a raise".into(),
        };
        let wire = Caller::super_admin().auth;
        for (auth, brk, allowed) in [
            (&cli(), planned(), true),
            (&wire, planned(), false),
            (&cli(), last, false),
        ] {
            let answer = answered_offline(deps.guard_stores(), auth, &did, &did, brk).await;
            assert_eq!(answer.is_ok(), allowed, "{}: {answer:?}", auth.did);
        }
    }

    /// A log that needs witness proofs refuses the raise before anything is
    /// minted or signed.
    #[tokio::test]
    async fn a_witnessed_log_refuses_the_raise() {
        use affinidi_tdk::secrets_resolver::secrets::Secret;
        use didwebvh_rs::parameters::Parameters;
        use didwebvh_rs::prelude::{DIDWebVHState, Multibase};
        use didwebvh_rs::witness::{Witness, Witnesses};
        use std::sync::Arc;

        let h = H::new().await;
        let did = h.level_one().await;
        transport(&h, &did).await;
        let mut key = Secret::generate_ed25519(None, None);
        let public = key.get_public_keymultibase().unwrap();
        key.id = format!("did:key:{public}#{public}");
        let parameters = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(public.clone())])),
            ..Default::default()
        };
        let named = Parameters {
            witness: Some(Arc::new(Witnesses::Value {
                threshold: 1,
                witnesses: vec![Witness::new(&*format!("did:key:{public}"))],
            })),
            ..Default::default()
        };
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:webvh:{SCID}:legacy.example",
        });
        let mut log = DIDWebVHState::default();
        let at = |secs: u64| {
            Some(std::time::SystemTime::now() - std::time::Duration::from_secs(1000 - secs))
        };
        log.create_log_entry(at(0), &document, &parameters, &key)
            .await
            .unwrap();
        // The entry that first names witnesses needs none; the next one does.
        let document = log.log_entries()[0].get_state().clone();
        log.create_log_entry(at(1), &document, &named, &key)
            .await
            .unwrap();
        let log: String = log
            .log_entries()
            .iter()
            .map(|e| serde_json::to_string(&e.log_entry).unwrap() + "\n")
            .collect();
        crate::webvh_store::store_did_log(&h.state.webvh_ks, &did, &log)
            .await
            .unwrap();
        let keys = h.state.keys_ks.prefix_keys("").await.unwrap().len();

        let why = preview(&h, &did).await.unwrap_err();
        assert_eq!(why.matches("Nothing was changed").count(), 1, "{why}");
        assert!(why.to_lowercase().contains("witness"), "{why}");
        assert_eq!(h.state.keys_ks.prefix_keys("").await.unwrap().len(), keys);
    }

    /// The bundle `vta contexts reprovision` seals holds the raised document's
    /// keys and none the raise removed.
    #[tokio::test]
    async fn the_bundle_after_a_raise_holds_the_new_keys_alone() {
        use crate::operations::export::{ExportDeps, gather_context_did_material};
        let h = H::new().await;
        let did = h.level_one().await;
        let mut context = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
            .await
            .unwrap()
            .unwrap();
        context.did = Some(did.clone());
        crate::contexts::store_context(&h.state.contexts_ks, &context)
            .await
            .unwrap();
        transport(&h, &did).await;
        let bundle = || async {
            let deps = ExportDeps {
                keys_ks: &h.state.keys_ks,
                contexts_ks: &h.state.contexts_ks,
                imported_ks: &h.state.imported_ks,
                audit: &h.state.audit_sink,
                acl_ks: &h.state.acl_ks,
                plans_ks: &h.state.dids_plans_ks,
                webvh_ks: &h.state.webvh_ks,
                webs_ks: &h.state.webs_ks,
                engine: &h.state.key_engine,
                approvers: None,
            };
            let (_, material) = gather_context_did_material(&deps, &cli(), CONTEXT, "test")
                .await
                .unwrap();
            let material = material.unwrap();
            let mut ids: Vec<String> = material.secrets.iter().map(|s| s.key_id.clone()).collect();
            ids.sort();
            ids
        };
        let before = bundle().await;
        let raise = preview(&h, &did).await.unwrap();
        apply(&h, &raise).await.unwrap();

        let after = bundle().await;
        assert!(before.iter().all(|id| !after.contains(id)), "{after:?}");
        let document = h.head(&did).await.document;
        for role in ["operational", "messaging"] {
            for id in role_ids(&document, role) {
                assert!(after.contains(&id), "{role} {id}: {after:?}");
            }
        }
    }
}
