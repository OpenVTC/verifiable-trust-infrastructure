//! The secret of an imported or internal key is its own, whatever name the
//! key has or had.

use axum::http::StatusCode;
use base64::Engine;
use serde_json::{Value, json};
use vta_sdk::keys::{KeyRecord, KeyType};
use vta_sdk::trust_tasks as t;
use vta_service::keys::store_key;
use vta_service::operations::keys::{
    CreateKeyParams, ExportChannel, ImportKeyParams, create_key, get_key_secret, import_key,
};
use vta_service::test_support::super_admin_claims;

use crate::key_record_names::{CALLER, OTHER, OWN, World, admin_of};

const OTHERS: u8 = 0x71;
const HELLO: &[u8] = b"hello";

async fn import(w: &World, context: &str, name: &str, secret: u8) -> Result<String, String> {
    let s = &w.ctx.state;
    let caller = if context == OWN { CALLER } else { OTHERS };
    import_key(
        &s.keys_ks,
        &s.imported_ks,
        &s.key_engine,
        &s.audit_sink,
        &admin_of(context, caller),
        ImportKeyParams {
            key_type: KeyType::Ed25519,
            private_key_bytes: vec![secret; 32],
            label: Some(name.into()),
            context_id: Some(context.into()),
            // The VTA's own namespace, which all contexts share.
            owner_handle: None,
        },
        "test",
    )
    .await
    .map(|r| r.key_id)
    .map_err(|e| e.to_string())
}

async fn internal(w: &World, context: &str, name: &str) -> String {
    let s = &w.ctx.state;
    create_key(
        &s.keys_ks,
        &s.internal_ks,
        &s.contexts_ks,
        &s.key_engine,
        &s.audit_sink,
        &s.acl_ks,
        &super_admin_claims(),
        CreateKeyParams {
            owner_handle: None,
            internal: true,
            key_type: KeyType::Ed25519,
            derivation_path: None,
            key_id: Some(name.into()),
            mnemonic: None,
            label: None,
            context_id: Some(context.into()),
        },
        "test",
    )
    .await
    .expect("created")
    .key_id
}

/// Store the record `from` as `to`, as a rename by an earlier version did.
async fn renamed_by_an_earlier_version(w: &World, from: &str, to: &str) {
    let mut record: KeyRecord = w.key(from).await.expect("a key");
    record.key_id = to.into();
    assert!(w.key(to).await.is_none());
    w.ctx.keys_ks.insert(store_key(to), &record).await.unwrap();
    w.ctx.keys_ks.remove(store_key(from)).await.unwrap();
}

async fn rename(w: &World, from: &str, to: &str) -> (StatusCode, Value) {
    let names = json!({ "keyId": from, "keyOwner": w.vta, "newKeyId": to });
    match w.key(from).await.and_then(|r| r.context_id).as_deref() {
        Some(OWN) => w.as_caller("admin", t::TASK_KEYS_RENAME_0_2, names).await,
        _ => w.as_operator(t::TASK_KEYS_RENAME_0_2, names).await,
    }
}

async fn revoke(w: &World, id: &str) -> (StatusCode, Value) {
    w.as_operator(
        t::TASK_KEYS_REVOKE_0_2,
        json!({ "keyId": id, "keyOwner": w.vta }),
    )
    .await
}

/// Whether the VTA signs as `id`, and if so with the key its record names.
async fn signs(w: &World, id: &str) -> bool {
    let record = w.key(id).await.expect("a record");
    let request = json!({
        "keyId": id,
        "keyOwner": w.vta,
        "payload": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(HELLO),
        "algorithm": "EdDSA",
    });
    let (status, body) = if record.context_id.as_deref() == Some(OWN) {
        w.as_caller("admin", t::TASK_KEYS_SIGN_0_2, request).await
    } else {
        w.as_operator(t::TASK_KEYS_SIGN_0_2, request).await
    };
    if status != StatusCode::OK {
        return false;
    }
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body["payload"]["signature"].as_str().expect("a signature"))
        .unwrap();
    let (_, key) = multibase::decode(&record.public_key).unwrap();
    ed25519_dalek::VerifyingKey::try_from(&key[2..])
        .unwrap()
        .verify_strict(
            &vta_sdk::protocols::key_management::sign::opaque_signing_input(HELLO),
            &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
        )
        .expect("the signature is the recorded key's");
    true
}

async fn exports(w: &World, id: &str) -> bool {
    let s = &w.ctx.state;
    get_key_secret(
        &s.keys_ks,
        &s.imported_ks,
        &s.contexts_ks,
        &s.acl_ks,
        vta_service::operations::persona::PersonaStores::from_state(s),
        &s.key_engine,
        &s.audit_sink,
        &admin_of(OWN, CALLER),
        id,
        ExportChannel::EndToEnd("test"),
    )
    .await
    .is_ok()
}

async fn stored(w: &World) -> usize {
    w.ctx
        .state
        .imported_ks
        .prefix_iter_raw("secret:")
        .await
        .unwrap()
        .len()
        + w.ctx
            .state
            .internal_ks
            .prefix_iter_raw("internal:")
            .await
            .unwrap()
            .len()
}

/// A key whose secret is stored under its name keeps the name, and the audit
/// log has both names of the refused rename.
#[tokio::test]
async fn an_imported_or_internal_key_is_not_renamed() {
    let w = World::new(vti_common::acl::Role::Admin).await;
    let imported = import(&w, OTHER, "vk", 7).await.unwrap();
    let made = internal(&w, OTHER, "vi").await;
    for (id, new) in [(imported, "vk2"), (made, "vi2")] {
        let (status, body) = rename(&w, &id, new).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(signs(&w, &id).await);
        let rows = w.audit_rows("key.rename").await;
        assert!(
            rows.iter()
                .any(|r| r.contains("denied") && r.contains(&id) && r.contains(new)),
            "{rows:?}"
        );
    }
}

/// A rename of any other key is audited with both names.
#[tokio::test]
async fn a_rename_is_audited_with_both_names() {
    let w = World::new(vti_common::acl::Role::Admin).await;
    let (status, body) = w
        .as_caller(
            "admin",
            t::TASK_KEYS_CREATE_0_2,
            json!({ "keyType": "ed25519", "keyId": "before", "contextId": OWN }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = w
        .as_caller(
            "admin",
            t::TASK_KEYS_RENAME_0_2,
            json!({ "keyId": "before", "newKeyId": "after" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = w.audit_rows("key.rename").await;
    assert!(
        rows.iter()
            .any(|r| r.contains("success") && r.contains("before") && r.contains("after")),
        "{rows:?}"
    );
}

/// The secret an earlier version left under a key's old name serves no other
/// key: not one renamed to the name, and not one imported under it.
#[tokio::test]
async fn a_secret_left_under_an_old_name_is_no_other_keys() {
    let w = World::new(vti_common::acl::Role::Admin).await;
    import(&w, OTHER, "vk", 7).await.unwrap();
    internal(&w, OTHER, "vi").await;
    renamed_by_an_earlier_version(&w, "vk", "vk2").await;
    renamed_by_an_earlier_version(&w, "vi", "vi2").await;

    // Taken by a rename: refused now, and useless where it was done before.
    import(&w, OWN, "mk", 9).await.unwrap();
    internal(&w, OWN, "mi").await;
    for (mine, old) in [("mk", "vk"), ("mi", "vi")] {
        assert!(!rename(&w, mine, old).await.0.is_success());
        renamed_by_an_earlier_version(&w, mine, old).await;
        assert!(!signs(&w, old).await, "{old}");
        assert!(!exports(&w, old).await, "{old}");
        // Back to its own name, and it is the caller's own key again.
        let (status, body) = rename(&w, old, mine).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(signs(&w, mine).await);
    }

    // Taken by an import: refused, and the secret there stays.
    import(&w, OWN, "vk", 5).await.expect_err("taken");
    assert!(w.key("vk").await.is_none());
    for (now, old) in [("vk2", "vk"), ("vi2", "vi")] {
        assert!(!signs(&w, now).await);
        assert!(!rename(&w, now, "another").await.0.is_success());
        let (status, body) = rename(&w, now, old).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(signs(&w, old).await);
    }
}

/// A revocation destroys the key's own secret, whatever name it is under, and
/// no other key's. Where it finds none it says so.
#[tokio::test]
async fn a_revocation_destroys_the_keys_own_secret() {
    let w = World::new(vti_common::acl::Role::Admin).await;
    import(&w, OTHER, "vk", 7).await.unwrap();
    internal(&w, OTHER, "vi").await;
    renamed_by_an_earlier_version(&w, "vk", "vk2").await;
    renamed_by_an_earlier_version(&w, "vi", "vi2").await;
    import(&w, OWN, "mk", 9).await.unwrap();
    renamed_by_an_earlier_version(&w, "mk", "vk").await;
    assert_eq!(stored(&w).await, 3);

    // `vk` has another key's secret under its name: its own goes.
    let (status, body) = revoke(&w, "vk").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["payload"].get("ext").is_none(), "{body}");
    assert_eq!(stored(&w).await, 2);
    for id in ["vk2", "vi2"] {
        let (status, body) = revoke(&w, id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["payload"].get("ext").is_none(), "{body}");
    }
    assert_eq!(stored(&w).await, 0);

    import(&w, OTHER, "gone", 3).await.unwrap();
    w.ctx.state.imported_ks.remove("secret:gone").await.unwrap();
    let (status, body) = revoke(&w, "gone").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["status"], "revoked");
    assert_eq!(
        body["payload"]["ext"]["org.openvtc.key-secret"]["notDestroyed"][0]["keyId"],
        "gone"
    );
    let rows = w.audit_rows("key.secret_destroy").await;
    assert_eq!(rows.iter().filter(|r| r.contains("success")).count(), 3);
    assert!(
        rows.iter()
            .any(|r| r.contains("failure") && r.contains("gone")),
        "{rows:?}"
    );
}

/// A context takes the secrets of its keys with it, and no other context's.
#[tokio::test]
async fn a_deleted_context_takes_its_keys_secrets_with_it() {
    let w = World::new(vti_common::acl::Role::Admin).await;
    import(&w, OTHER, "vk", 7).await.unwrap();
    internal(&w, OTHER, "vi").await;
    renamed_by_an_earlier_version(&w, "vk", "vk2").await;
    renamed_by_an_earlier_version(&w, "vi", "vi2").await;
    import(&w, OWN, "mk", 9).await.unwrap();
    renamed_by_an_earlier_version(&w, "mk", "vk").await;
    let delete = async |id: &str| {
        let (status, body) = w
            .as_operator(
                t::TASK_CONTEXTS_DELETE_1_2,
                json!({ "id": id, "force": true }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };
    delete(OWN).await;
    assert_eq!(stored(&w).await, 2);
    let (status, body) = rename(&w, "vk2", "vk").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(signs(&w, "vk").await);
    renamed_by_an_earlier_version(&w, "vk", "vk2").await;
    delete(OTHER).await;
    assert_eq!(stored(&w).await, 0);
}

/// In an owner's own namespace a key goes back to its name there.
#[tokio::test]
async fn a_key_in_an_owners_namespace_is_renamed_back() {
    let w = World::new(vti_common::acl::Role::Admin).await;
    let (status, body) = w
        .as_caller(
            "admin",
            t::TASK_KEYS_CREATE_0_2,
            json!({ "keyType": "ed25519", "keyId": "vi", "contextId": OWN, "internal": true }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let handle: String = w
        .ctx
        .keys_ks
        .get(format!("owner_did:{}", admin_of(OWN, CALLER).did))
        .await
        .unwrap()
        .expect("a namespace");
    let (home, now) = (format!("{handle}/vi"), format!("{handle}/vi2"));
    renamed_by_an_earlier_version(&w, &home, &now).await;
    let own_rename = async |to: &str| {
        w.as_caller(
            "admin",
            t::TASK_KEYS_RENAME_0_2,
            json!({ "keyId": "vi2", "newKeyId": to }),
        )
        .await
    };
    assert_eq!(own_rename("vi3").await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = own_rename("vi").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(w.key(&home).await.is_some());
    assert!(w.key(&now).await.is_none());
}

/// Whatever key has the old name now, a revocation ends the revoked key's own
/// secret alone.
#[tokio::test]
async fn a_revocation_leaves_the_secret_of_the_key_that_has_the_name_now() {
    // The name was taken by a rename: under it is still the first key's secret.
    let w = World::new(vti_common::acl::Role::Admin).await;
    import(&w, OTHER, "vk", 7).await.unwrap();
    internal(&w, OTHER, "vi").await;
    import(&w, OWN, "mk", 9).await.unwrap();
    internal(&w, OWN, "mi").await;
    for (old, now, mine) in [("vk", "vk2", "mk"), ("vi", "vi2", "mi")] {
        renamed_by_an_earlier_version(&w, old, now).await;
        renamed_by_an_earlier_version(&w, mine, old).await;
        let before = stored(&w).await;
        let (status, body) = revoke(&w, now).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["payload"].get("ext").is_none(), "{body}");
        assert_eq!(stored(&w).await, before - 1);
        let (status, body) = rename(&w, old, mine).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(signs(&w, mine).await, "{mine}");
    }

    // A new key was stored over it: under the name is the new key's secret.
    let w = World::new(vti_common::acl::Role::Admin).await;
    import(&w, OTHER, "vk", 7).await.unwrap();
    internal(&w, OTHER, "vi").await;
    let s = &w.ctx.state;
    for (old, now) in [("vk", "vk2"), ("vi", "vi2")] {
        renamed_by_an_earlier_version(&w, old, now).await;
    }
    s.imported_ks.remove("secret:vk").await.unwrap();
    s.internal_ks.remove("internal:vi").await.unwrap();
    import(&w, OWN, "vk", 9).await.unwrap();
    internal(&w, OWN, "vi").await;
    for (old, now) in [("vk", "vk2"), ("vi", "vi2")] {
        let (status, body) = revoke(&w, now).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["payload"]["ext"]["org.openvtc.key-secret"]["notDestroyed"][0]["keyId"],
            now
        );
        assert_eq!(stored(&w).await, 2);
        assert!(signs(&w, old).await, "{old}");
    }
}
