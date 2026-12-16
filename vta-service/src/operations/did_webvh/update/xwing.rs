//! X-Wing key-agreement methods on a `did:webvh` this VTA manages
//! (`keys/_shared/0.4` CONVENTIONS §7), and the shared document helpers the
//! post-quantum update steps use.
//!
//! This VTA lists **no** X-Wing key. `vta/webvh/dids/update` 1.2 and 1.3
//! derived one from the DID's X25519 key-agreement secret; a quantum adversary
//! recovers that secret from the X25519 key published beside it, and the
//! X-Wing key with it, so the derived key protected nothing a version 1 seal
//! did not. Version 1.4 withdraws the derivation, and lets an agent offer the
//! sealed transfer version 3 alone (ML-KEM-1024, the CNSA 2.0 suite), which
//! this VTA does. No DID it manages publishes a sealing key: a party wanting a
//! version 3 seal names a fresh ML-KEM-1024 key in the request that asks for
//! one (`external/credentials/issue/0.5` `sealingKey`).
//!
//! - **`xwingKeyAgreement: true`** is refused `xwingKeyNotOffered`
//!   ([`apply`]);
//! - **`xwingKeyAgreement: false`** removes every X-Wing method, a derived one
//!   included, with its references and its `@context` term ([`apply`]);
//! - **absent**, an entry may not list an X-Wing method at all: one its X25519
//!   key-agreement secret derives is `derivedXWingKey`, any other
//!   `sealingKeyNotHeld` (update 1.4 item 4, [`check_listed`]);
//! - **a rotation** removes every X-Wing method ([`remove_all`]): a derived
//!   key would otherwise go on naming the X25519 secret just replaced.

use serde_json::Value;
use vta_sdk::keys::{KeyRecord, KeyType};
use vta_sdk::sealed_transfer::xwing_vm::XWING_KEY_AGREEMENT_TYPE;

use super::errors::UpdateDidWebvhError;
use super::rotate::RELATIONSHIPS;
use crate::keys::store_key;
use crate::store::KeyspaceHandle;

/// `id` as an absolute method id of `did`.
pub(super) fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

/// Every method object `doc` defines: in `verificationMethod`, or embedded in
/// a relationship.
pub(super) fn methods(doc: &Value) -> Vec<&Value> {
    let Some(obj) = doc.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (field, value) in obj {
        let Some(entries) = value.as_array() else {
            continue;
        };
        if field == "verificationMethod" {
            out.extend(entries.iter());
        } else if RELATIONSHIPS.contains(&field.as_str()) {
            out.extend(entries.iter().filter(|e| e.is_object()));
        }
    }
    out
}

/// The ids of `doc`'s `keyAgreement` entries, by reference or embedded.
pub(super) fn key_agreement_ids(doc: &Value, did: &str) -> Vec<String> {
    doc.get("keyAgreement")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| match e {
                    Value::String(id) => Some(absolute(did, id)),
                    Value::Object(o) => o
                        .get("id")
                        .and_then(Value::as_str)
                        .map(|id| absolute(did, id)),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn is_xwing(vm: &Value) -> bool {
    vm.get("type").and_then(Value::as_str) == Some(XWING_KEY_AGREEMENT_TYPE)
}

/// Whether `doc` defines an X-Wing key-agreement method.
pub(crate) fn publishes_xwing(doc: &Value) -> bool {
    methods(doc).into_iter().any(is_xwing)
}

/// The key-agreement methods of `doc` that are not X-Wing ones: `(id, published
/// multibase)`. The VTA mints one key-agreement algorithm, X25519, so these are
/// the candidates an X-Wing method is derived from.
fn classical_key_agreement(doc: &Value, did: &str) -> Vec<(String, String)> {
    let ka = key_agreement_ids(doc, did);
    methods(doc)
        .into_iter()
        .filter(|vm| !is_xwing(vm))
        .filter_map(|vm| {
            let id = absolute(did, vm.get("id")?.as_str()?);
            let mb = vm.get("publicKeyMultibase")?.as_str()?.to_string();
            ka.contains(&id).then_some((id, mb))
        })
        .collect()
}

/// The `publicKeyMultibase` of every X-Wing method `doc` defines.
fn xwing_values(doc: &Value) -> Vec<String> {
    methods(doc)
        .into_iter()
        .filter(|vm| is_xwing(vm))
        .filter_map(|vm| vm.get("publicKeyMultibase")?.as_str().map(str::to_string))
        .collect()
}

/// Remove every X-Wing method of `doc`, every reference to one and the term
/// from `@context` (update 1.4 X-Wing item 3).
pub(super) fn remove_all(doc: &mut Value, did: &str) {
    let ids = xwing_ids(doc, did);
    remove_methods(doc, did, &ids);
    undefine_term(doc, XWING_KEY_AGREEMENT_TYPE);
}

/// What reaches key material for these checks: the DID's context and the
/// keyspaces, engine and audit sink key custody's audited door needs.
pub(super) struct Custody<'a> {
    pub context_id: &'a str,
    pub contexts_ks: &'a KeyspaceHandle,
    pub keys_ks: &'a KeyspaceHandle,
    pub engine: &'a crate::keys::engine::KeyEngine,
    pub audit: &'a vta_audit::SharedAuditSink,
    pub actor: &'a str,
    pub channel: &'a str,
}

/// The X25519 key-agreement methods `doc` publishes whose key record this VTA
/// holds, in the DID's context, **for the key the document publishes** (a
/// document publishing a key the record does not hold is not the VTA's key,
/// and the VTA cannot vouch for an X-Wing key beside it).
async fn held_key_agreement(
    doc: &Value,
    did: &str,
    custody: &Custody<'_>,
) -> Result<Vec<KeyRecord>, UpdateDidWebvhError> {
    let mut held = Vec::new();
    for (id, published) in classical_key_agreement(doc, did) {
        let record: Option<KeyRecord> = custody
            .keys_ks
            .get(store_key(&id))
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("load key record: {e}")))?;
        if let Some(record) = record
            && record.key_id == id
            && record.key_type == KeyType::X25519
            && record.context_id.as_deref() == Some(custody.context_id)
            && record.public_key == published
        {
            held.push(record);
        }
    }
    Ok(held)
}

/// Whether `published` is the X-Wing key `record`'s X25519 secret derives
/// (the derivation of update 1.2 and 1.3). The secret is reached through key
/// custody, and only compared: nothing here can seal or open with the key.
async fn derived_from(
    record: &KeyRecord,
    published: &str,
    custody: &Custody<'_>,
) -> Result<bool, UpdateDidWebvhError> {
    let Ok(public) = vta_sdk::sealed_transfer::xwing_vm::decode_public_key_multibase(published)
    else {
        return Ok(false);
    };
    let key = crate::operations::key_custody::derive_record_key(
        custody.contexts_ks,
        custody.keys_ks,
        custody.engine,
        custody.audit,
        custody.actor,
        record,
        custody.channel,
    )
    .await
    .map_err(|e| match e {
        crate::error::AppError::Forbidden(m) => UpdateDidWebvhError::Forbidden(m),
        e => UpdateDidWebvhError::Persistence(format!("derive `{}`: {e}", record.key_id)),
    })?;
    let secret = key
        .x25519_secret()
        .map_err(|e| UpdateDidWebvhError::Library(format!("`{}`: {e}", record.key_id)))?;
    let bytes: zeroize::Zeroizing<[u8; 32]> =
        zeroize::Zeroizing::new(secret.get_private_bytes().try_into().map_err(|_| {
            UpdateDidWebvhError::Library(format!("`{}` is not a 32-byte secret", record.key_id))
        })?);
    Ok(vta_sdk::sealed_transfer::xwing_key_is_derived_from_key_agreement(&bytes, &public))
}

/// The absolute ids of every X-Wing method `doc` defines.
pub(super) fn xwing_ids(doc: &Value, did: &str) -> Vec<String> {
    methods(doc)
        .into_iter()
        .filter(|vm| is_xwing(vm))
        .filter_map(|vm| vm.get("id")?.as_str().map(|id| absolute(did, id)))
        .collect()
}

/// Refuse a resulting document that lists any X-Wing method when
/// `xwingKeyAgreement` is absent (update 1.4 X-Wing item 4): this VTA mints no
/// X-Wing key, so every one is either the derived key of 1.2 and 1.3 —
/// `derivedXWingKey` — or a key it did not mint, `sealingKeyNotHeld`.
pub(super) async fn check_listed(
    doc: &Value,
    did: &str,
    custody: &Custody<'_>,
) -> Result<(), UpdateDidWebvhError> {
    let listed = xwing_values(doc);
    if listed.is_empty() {
        return Ok(());
    }
    for record in held_key_agreement(doc, did, custody).await? {
        for published in &listed {
            if derived_from(&record, published, custody).await? {
                return Err(UpdateDidWebvhError::DerivedXWingKey(format!(
                    "{did}'s document lists an X-Wing key-agreement key derived from the X25519 \
                     key-agreement secret of `{}` (the derivation of vta/webvh/dids/update 1.2 \
                     and 1.3), which gives no post-quantum protection: send \
                     xwingKeyAgreement: false to remove it",
                    record.key_id
                )));
            }
        }
    }
    Err(UpdateDidWebvhError::SealingKeyNotHeld(format!(
        "{did}'s document would list an X-Wing key-agreement method whose key this VTA did not \
         mint; it lists no X-Wing keys. Send xwingKeyAgreement: false to remove it"
    )))
}

/// Apply `xwingKeyAgreement` to `doc`, the document of `did` (update 1.4,
/// "Listing an X-Wing key-agreement key").
///
/// - `true`: refused `xwingKeyNotOffered` before anything else — this VTA
///   offers the sealed transfer version 3 alone ("An agent may offer version 3
///   alone").
/// - `false`: every X-Wing method, every reference to one and the term are
///   removed ([`remove_all`]); everything else is left as it was.
pub(super) fn apply(doc: &mut Value, did: &str, list: bool) -> Result<(), UpdateDidWebvhError> {
    if list {
        return Err(UpdateDidWebvhError::XwingKeyNotOffered(format!(
            "this VTA lists no X-Wing key on {did}: it offers the post-quantum sealed transfer \
             version 3 (ML-KEM-1024) alone, to a key named in each request for one"
        )));
    }
    remove_all(doc, did);
    Ok(())
}

/// The entry's absolute id, whether a reference or an embedded method.
pub(super) fn entry_id(entry: &Value, did: &str) -> Option<String> {
    match entry {
        Value::String(id) => Some(absolute(did, id)),
        Value::Object(o) => o
            .get("id")
            .and_then(Value::as_str)
            .map(|id| absolute(did, id)),
        _ => None,
    }
}

/// Remove the methods `ids` from `verificationMethod` and every relationship,
/// by reference or embedded.
pub(super) fn remove_methods(doc: &mut Value, did: &str, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    for (field, value) in obj.iter_mut() {
        if field != "verificationMethod" && !RELATIONSHIPS.contains(&field.as_str()) {
            continue;
        }
        if let Value::Array(entries) = value {
            entries.retain(|e| entry_id(e, did).is_none_or(|id| !ids.contains(&id)));
        }
    }
}

/// Remove `term` from every `@context` object, dropping an object it leaves
/// empty.
pub(super) fn undefine_term(doc: &mut Value, term: &str) {
    let Some(ctx) = doc.get_mut("@context") else {
        return;
    };
    match ctx {
        Value::Array(entries) => {
            for entry in entries.iter_mut() {
                if let Value::Object(o) = entry {
                    o.remove(term);
                }
            }
            entries.retain(|e| !matches!(e, Value::Object(o) if o.is_empty()));
        }
        Value::Object(o) => {
            o.remove(term);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:QmScid:example.com";

    fn doc_with_xwing() -> Value {
        json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                { XWING_KEY_AGREEMENT_TYPE: "https://w3id.org/vti#XWingKeyAgreementKey2026" }
            ],
            "id": DID,
            "verificationMethod": [
                { "id": "#key-0", "type": "Multikey", "controller": DID,
                  "publicKeyMultibase": "z6MkSigning" },
                { "id": "#key-1", "type": "Multikey", "controller": DID,
                  "publicKeyMultibase": "z6LSka" },
                { "id": "#key-2", "type": XWING_KEY_AGREEMENT_TYPE, "controller": DID,
                  "publicKeyMultibase": "zXWing" }
            ],
            "authentication": ["#key-0"],
            "keyAgreement": ["#key-1", "#key-2"]
        })
    }

    /// `false` removes the method, its references and the term, and nothing
    /// else.
    #[test]
    fn removal_drops_the_method_its_references_and_the_term() {
        let mut doc = doc_with_xwing();
        apply(&mut doc, DID, false).unwrap();
        assert!(!publishes_xwing(&doc));
        assert_eq!(doc["keyAgreement"], json!(["#key-1"]));
        assert_eq!(doc["@context"], json!(["https://www.w3.org/ns/did/v1"]));
        assert_eq!(doc["verificationMethod"].as_array().unwrap().len(), 2);
    }

    /// `true` is refused before the document is touched: this VTA offers the
    /// sealed transfer version 3 alone (update 1.4, `xwingKeyNotOffered`).
    #[test]
    fn listing_an_xwing_key_is_refused_xwing_key_not_offered() {
        let mut doc = doc_with_xwing();
        let before = doc.clone();
        let err = apply(&mut doc, DID, true).unwrap_err();
        assert!(matches!(err, UpdateDidWebvhError::XwingKeyNotOffered(_)));
        assert_eq!(doc, before);
    }
}
