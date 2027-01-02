//! `vta did-mgmt dids recover-keys` (`did_webvh::key_recovery`): the key store
//! as it was before a change, beside the log with it, is what a power failure
//! and `restore-log` leave.

use super::*;
use crate::operations::did_webvh::key_recovery::{
    Found, LOOK_AHEAD, Recovery, Stores, Use, count_missing, look, recover,
};
use crate::operations::did_webvh::key_role_append::committed_update_key;
use crate::operations::did_webvh::{
    RotateDidWebvhKeysOptions, UpdateDidWebvhError, WebvhDeps, rotate_did_webvh_keys,
};
use crate::operations::dids::role_keys::binding;
use crate::operations::key_custody::key_out_of_force;
use vta_sdk::keys::{KeyRecord, KeyStatus};

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

async fn rows(h: &H) -> Rows {
    let rows = h.state.keys_ks.prefix_iter_raw("").await.unwrap();
    rows.into_iter()
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect()
}

/// The key store goes back to `before`.
async fn lose(h: &H, before: &Rows) {
    for (key, _) in rows(h).await {
        h.state.keys_ks.remove(key).await.unwrap();
    }
    for (key, value) in before {
        h.state
            .keys_ks
            .insert_raw(key.clone(), value.clone())
            .await
            .unwrap();
    }
}

fn stores(h: &H) -> Stores<'_> {
    Stores {
        webvh_ks: &h.state.webvh_ks,
        keys_ks: &h.state.keys_ks,
        contexts_ks: &h.state.contexts_ks,
        plans_ks: &h.state.dids_plans_ks,
    }
}

async fn looked(h: &H, did: &str) -> Recovery {
    look(stores(h), &h.state.key_engine, did, LOOK_AHEAD)
        .await
        .unwrap()
}

async fn rotate(h: &H, did: &str) -> Result<(), UpdateDidWebvhError> {
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let head = read_head(&h.state.webvh_ks, did).await.unwrap().unwrap();
    rotate_did_webvh_keys(
        &WebvhDeps::from_app_state(&h.state, resolver),
        &Caller::super_admin().auth,
        &head.record.scid,
        RotateDidWebvhKeysOptions::default(),
        None,
        None,
        "test",
    )
    .await
    .map(|_| ())
}

async fn record(h: &H, id: &str) -> Option<KeyRecord> {
    h.state
        .keys_ks
        .get(crate::keys::store_key(id))
        .await
        .unwrap()
}

/// A later key of another name, made where `key` was.
async fn take_path(h: &H, id: &str, key: &Found) {
    crate::keys::save_key_record(
        &h.state.keys_ks,
        id,
        &key.derivation_path,
        key.key_type.clone(),
        &key.public_key,
        id,
        Some(CONTEXT),
        Some(0),
        vta_sdk::keys::KeyPurpose::DidVerificationMethod,
    )
    .await
    .unwrap();
}

/// Each key of the document, by id.
async fn published(h: &H, did: &str) -> Vec<(String, String)> {
    h.document(did).await["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let id = m["id"].as_str().unwrap();
            let id = id.strip_prefix(did).unwrap_or(id);
            let key = m["publicKeyMultibase"].as_str().unwrap();
            (format!("{did}{id}"), key.to_string())
        })
        .collect()
}

fn purposes(r: &Recovery) -> Vec<&Use> {
    r.found.iter().map(|k| &k.purpose).collect()
}

async fn counter(h: &H) -> u32 {
    let context = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    crate::keys::paths::peek_path_counter(&h.state.keys_ks, &context.base_path)
        .await
        .unwrap()
}

/// At level 1, with and without pre-rotation: the keys of two lost rotations
/// are found, and the DID can be changed again.
#[tokio::test]
async fn the_keys_of_a_lost_rotation_are_found_again() {
    for pre_rotation in [0, 1] {
        let h = H::new().await;
        let did = h.level_one(pre_rotation).await;
        let old = published(&h, &did).await;
        let before = rows(&h).await;
        rotate(&h, &did).await.unwrap();
        rotate(&h, &did).await.unwrap();
        let reached = counter(&h).await;
        let now = published(&h, &did).await;
        assert_eq!(count_missing(stores(&h), &did).await.unwrap(), 0);

        lose(&h, &before).await;
        let missing = count_missing(stores(&h), &did).await.unwrap();
        assert_eq!(missing, now.len() + 1, "its next key, and the document's");
        let found = looked(&h, &did).await;
        assert_eq!(found.found.len(), missing, "{found:#?}");
        assert!(found.left.is_empty(), "{found:#?}");
        assert_eq!(rows(&h).await.len(), before.len(), "looking writes nothing");

        recover(&h.state.keys_ks, &found).await.unwrap();
        assert_eq!(counter(&h).await, reached, "no path is used twice");
        for ((id, key), (_, old)) in now.iter().zip(&old) {
            let stored = record(&h, id).await.unwrap();
            assert_eq!(
                (&stored.public_key, stored.status),
                (key, KeyStatus::Active)
            );
            let kept = rows(&h)
                .await
                .iter()
                .filter_map(|(_, v)| serde_json::from_slice::<KeyRecord>(v).ok())
                .find(|r| r.public_key == *old)
                .unwrap();
            assert_eq!(kept.status, KeyStatus::Revoked, "the replaced key");
        }
        assert!(looked(&h, &did).await.found.is_empty());
        rotate(&h, &did).await.unwrap();
        assert_ne!(published(&h, &did).await, now);
    }
}

/// New keys are derived below branch `b` from now on, as after a restore.
async fn enter(h: &H, b: u32) {
    let (keys, contexts) = (&h.state.keys_ks, &h.state.contexts_ks);
    vta_support::key_counters::enter_branch(keys, contexts, b)
        .await
        .unwrap();
}

/// After a restore drew a branch, keys are found below the base they were made
/// under: the one before, or the branch itself, before and after its first path.
/// Only the counter in force moves.
#[tokio::test]
async fn keys_are_found_below_every_base_of_the_context() {
    let h = H::new().await;
    let did = h.level_one(0).await;
    let before = rows(&h).await;
    rotate(&h, &did).await.unwrap();

    // Made below the plain base, past the counter the restore brought.
    lose(&h, &before).await;
    let first = vti_common::store::branch::FIRST;
    enter(&h, first).await;
    let found = looked(&h, &did).await;
    assert!(
        found.left.is_empty() && !found.found.is_empty(),
        "{found:#?}"
    );
    recover(&h.state.keys_ks, &found).await.unwrap();
    assert_eq!(counter(&h).await, 0, "the branch handed out nothing");

    for _ in 0..2 {
        let before = rows(&h).await;
        rotate(&h, &did).await.unwrap();
        let reached = counter(&h).await;
        lose(&h, &before).await;
        let found = looked(&h, &did).await;
        assert!(found.left.is_empty(), "{found:#?}");
        let below = format!("/{first}'/");
        assert!(
            found
                .found
                .iter()
                .all(|k| k.derivation_path.contains(&below))
        );
        recover(&h.state.keys_ks, &found).await.unwrap();
        assert_eq!(counter(&h).await, reached, "no path is used twice");
    }
    rotate(&h, &did).await.unwrap();
}

/// A counter or a base that changed after the search writes nothing, also where
/// no path would be allocated.
#[tokio::test]
async fn a_recovery_looked_for_before_a_change_is_refused() {
    let h = H::new().await;
    let did = h.level_one(0).await;
    let before = rows(&h).await;
    rotate(&h, &did).await.unwrap();
    let now = rows(&h).await;
    let (id, _) = published(&h, &did).await.remove(0);
    let context = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    for lost_all in [true, false] {
        for new_base in [true, false] {
            match lost_all {
                true => lose(&h, &before).await,
                false => {
                    lose(&h, &now).await;
                    let key = crate::keys::store_key(&id);
                    h.state.keys_ks.remove(key).await.unwrap();
                }
            }
            let found = looked(&h, &did).await;
            assert!(!found.found.is_empty(), "{found:#?}");
            if new_base {
                enter(&h, vti_common::store::branch::FIRST).await;
            } else {
                crate::keys::paths::allocate_path(&h.state.keys_ks, &context.base_path)
                    .await
                    .unwrap();
            }
            let held = rows(&h).await;
            let e = recover(&h.state.keys_ks, &found).await.unwrap_err();
            assert!(matches!(e, vti_common::error::AppError::Conflict(_)), "{e}");
            assert_eq!(rows(&h).await, held);
        }
    }
}

/// At level 2: the update key and the added key, each with its role again.
#[tokio::test]
async fn the_role_keys_of_a_lost_change_are_found_again() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_two(&sa).await;
    let before = rows(&h).await;
    let add = || json!({ "did": did, "role": "operational", "keyType": "ed25519" });
    let b = h.add(&sa, add()).await;
    let id = b["keys"][0]["verificationMethod"].as_str().unwrap();
    let as_made = binding(&h.state.keys_ks, id).await.unwrap().unwrap();

    lose(&h, &before).await;
    let head = read_head(&h.state.webvh_ks, &did).await.unwrap().unwrap();
    let why = committed_update_key(&h.state.keys_ks, &head)
        .await
        .unwrap_err();
    assert!(why.to_string().contains("recover-keys"), "{why}");

    let found = looked(&h, &did).await;
    assert_eq!(
        purposes(&found),
        [&Use::NextEntry, &Use::Method(id.to_string())],
        "{found:#?}"
    );
    recover(&h.state.keys_ks, &found).await.unwrap();
    let again = binding(&h.state.keys_ks, id).await.unwrap().unwrap();
    assert_eq!(
        (again.role, again.slot, again.assurance_level, again.export),
        (
            as_made.role,
            as_made.slot,
            as_made.assurance_level,
            as_made.export
        )
    );
    committed_update_key(&h.state.keys_ks, &head).await.unwrap();
    h.add(&sa, add()).await;

    // Made at the update key's path since: nothing else can sign the next
    // entry, so it comes back, and says so.
    let recovered = rows(&h).await;
    h.add(&sa, add()).await;
    lose(&h, &recovered).await;
    take_path(&h, "another", &looked(&h, &did).await.found[0]).await;
    let found = looked(&h, &did).await;
    assert_eq!(found.found[0].purpose, Use::NextEntry);
    assert_eq!(found.found[0].shared_with.as_deref(), Some("another"));
    recover(&h.state.keys_ks, &found).await.unwrap();
    h.add(&sa, add()).await;
}

/// A key that a lost retirement took out of the document is out of force again.
#[tokio::test]
async fn a_role_key_the_document_no_longer_has_is_revoked() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_two(&sa).await;
    let b = h
        .add(
            &sa,
            json!({ "did": did, "role": "operational", "keyType": "ed25519" }),
        )
        .await;
    let id = b["keys"][0]["verificationMethod"].as_str().unwrap();
    let before = rows(&h).await;
    let retire = "https://trusttasks.org/spec/vta/dids/keys/retire/1.2";
    let call = |payload: Value| async {
        body(
            &crate::trust_tasks::dids_keys_retire::handle_keys_retire(
                &h.state,
                &sa.auth,
                doc_with(&sa.auth.did, retire, payload),
            )
            .await,
        )
    };
    let mut payload = json!({ "did": did, "verificationMethod": id });
    let b = call(payload.clone()).await;
    payload["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = call(payload.clone()).await;
    h.approve(&sa, &held).await;
    let b = call(payload).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");

    lose(&h, &before).await;
    assert!(key_out_of_force(&h.state.keys_ks, id).await.is_none());
    let found = looked(&h, &did).await;
    assert_eq!(found.gone, [id.to_string()]);
    assert_eq!(purposes(&found), [&Use::NextEntry]);
    recover(&h.state.keys_ks, &found).await.unwrap();
    assert!(key_out_of_force(&h.state.keys_ks, id).await.is_some());
}

/// So is one that a lost revocation for compromise left in the document, marked
/// as revoked.
#[tokio::test]
async fn a_role_key_the_document_has_as_revoked_is_revoked() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.level_two(&sa).await;
    let add = json!({ "did": did, "role": "operational", "keyType": "ed25519" });
    let b = h.add(&sa, add).await;
    let id = b["keys"][0]["verificationMethod"].as_str().unwrap();
    let before = rows(&h).await;
    let revoke = "https://trusttasks.org/spec/vta/dids/keys/revoke/1.2";
    let call = |payload: Value| async {
        body(
            &crate::trust_tasks::dids_keys_revoke::handle_keys_revoke(
                &h.state,
                &sa.auth,
                doc_with(&sa.auth.did, revoke, payload),
            )
            .await,
        )
    };
    let mut payload = json!({
        "did": did, "role": "operational", "verificationMethod": id,
        "compromisedSince": "2026-01-01T00:00:00Z",
    });
    let b = call(payload.clone()).await;
    payload["previewId"] = b["payload"]["expects"][0]["hint"]["preview"]["previewId"].clone();
    let held = call(payload.clone()).await;
    h.approve(&sa, &held).await;
    let b = call(payload).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let document = h.document(&did).await;
    let method = methods_of(&document, &did, id);
    assert!(method["revoked"].is_string(), "{document}");

    lose(&h, &before).await;
    assert!(key_out_of_force(&h.state.keys_ks, id).await.is_none());
    let found = looked(&h, &did).await;
    assert_eq!(found.gone, [id.to_string()]);
    assert!(!purposes(&found).contains(&&Use::Method(id.to_string())));
    recover(&h.state.keys_ks, &found).await.unwrap();
    assert!(key_out_of_force(&h.state.keys_ks, id).await.is_some());
    assert!(looked(&h, &did).await.gone.is_empty());
}

fn methods_of(document: &Value, did: &str, id: &str) -> Value {
    let methods = document["verificationMethod"].as_array().unwrap();
    let is_it = |m: &&Value| {
        let named = m["id"].as_str().unwrap();
        format!("{did}{}", named.strip_prefix(did).unwrap_or(named)) == id
    };
    methods.iter().find(is_it).cloned().unwrap_or_default()
}

/// What is not brought back: a key beyond the paths tried, one out of force, and
/// one of the document whose path was used again.
#[tokio::test]
async fn a_key_that_cannot_be_recovered_is_named() {
    let h = H::new().await;
    let did = h.level_one(0).await;
    let before = rows(&h).await;
    rotate(&h, &did).await.unwrap();
    let rotated = rows(&h).await;
    lose(&h, &before).await;
    let engine = &h.state.key_engine;
    let none = look(stores(&h), engine, &did, 0).await.unwrap();
    assert!(none.found.is_empty());
    assert!(none.left.iter().all(|l| l.why.contains("--look-ahead")));
    assert!(look(stores(&h), engine, &did, u32::MAX).await.is_err());

    // Every path after the counter is given out again, to keys of other names.
    let all = looked(&h, &did).await;
    for (i, key) in all.found.iter().enumerate() {
        take_path(&h, &format!("another-{i}"), key).await;
    }
    let shared = looked(&h, &did).await;
    // At level 1 any record of the key signs the next entry.
    assert!(shared.found.is_empty(), "{shared:#?}");
    assert_eq!(shared.left.len(), all.found.len() - 1, "{shared:#?}");
    assert!(shared.left.iter().all(|l| l.why.contains("another-")));

    // A record of one of them that is revoked.
    lose(&h, &rotated).await;
    let (id, _) = published(&h, &did).await.remove(0);
    let mut revoked = record(&h, &id).await.unwrap();
    lose(&h, &before).await;
    revoked.key_id = "kept-elsewhere".into();
    revoked.status = KeyStatus::Revoked;
    h.state
        .keys_ks
        .insert(crate::keys::store_key("kept-elsewhere"), &revoked)
        .await
        .unwrap();
    let found = looked(&h, &did).await;
    assert_eq!(found.left.len(), 1, "{found:#?}");
    assert!(found.left[0].why.contains("out of force"), "{found:#?}");
}
