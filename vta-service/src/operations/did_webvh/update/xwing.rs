//! X-Wing key-agreement methods on a `did:webvh` this VTA manages
//! (`keys/_shared/0.2` CONVENTIONS §7).
//!
//! An `XWingKeyAgreementKey2026` method is not a key of its own: its public
//! key is derived from the DID's X25519 key-agreement secret
//! ([`vta_sdk::sealed_transfer::derive_xwing_keypair_for_key_agreement`]), so
//! whoever holds that secret opens what is sealed to it. It therefore has no
//! key record, and nothing that rotates records reaches it. Every path that
//! publishes a new document has to keep the two in step instead:
//!
//! - **a rotation** replaces the X25519 key, so it re-derives the X-Wing key
//!   from the new secret ([`rederive_after_rotation`]);
//! - **a caller-supplied document** may carry an X-Wing method of its own, so
//!   one beside an X25519 key this VTA holds must be the key that secret
//!   derives ([`check_caller_document`]).
//!
//! Without them a rotation would leave a stale X-Wing key published: a sender
//! would seal to a key nobody can open any more, and the holder, which refuses
//! a v1 answer while it publishes an X-Wing key, could read neither.

use serde_json::Value;
use vta_sdk::keys::{KeyRecord, KeyType};
use vta_sdk::sealed_transfer::xwing_vm::XWING_KEY_AGREEMENT_TYPE;

use super::errors::UpdateDidWebvhError;
use super::rotate::RELATIONSHIPS;
use crate::keys::store_key;
use crate::store::KeyspaceHandle;

/// `id` as an absolute method id of `did`.
fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

/// Every method object `doc` defines: in `verificationMethod`, or embedded in
/// a relationship.
fn methods(doc: &Value) -> Vec<&Value> {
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
fn key_agreement_ids(doc: &Value, did: &str) -> Vec<String> {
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

fn is_xwing(vm: &Value) -> bool {
    vm.get("type").and_then(Value::as_str) == Some(XWING_KEY_AGREEMENT_TYPE)
}

/// Whether `doc` defines an X-Wing key-agreement method.
pub(super) fn publishes_xwing(doc: &Value) -> bool {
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

/// Set the `publicKeyMultibase` of every X-Wing method `doc` defines.
fn set_xwing(doc: &mut Value, multibase: &str) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    for (field, value) in obj.iter_mut() {
        let Value::Array(entries) = value else {
            continue;
        };
        if field != "verificationMethod" && !RELATIONSHIPS.contains(&field.as_str()) {
            continue;
        }
        for vm in entries.iter_mut().filter(|e| is_xwing(e)) {
            if let Some(o) = vm.as_object_mut() {
                o.insert(
                    "publicKeyMultibase".into(),
                    Value::String(multibase.to_string()),
                );
            }
        }
    }
}

/// The `publicKeyMultibase` of every X-Wing method `doc` defines.
fn xwing_values(doc: &Value) -> Vec<String> {
    methods(doc)
        .into_iter()
        .filter(|vm| is_xwing(vm))
        .filter_map(|vm| vm.get("publicKeyMultibase")?.as_str().map(str::to_string))
        .collect()
}

/// After a rotation has replaced the key behind each method of `doc`: re-derive
/// every X-Wing method from the **new** X25519 key-agreement secret.
///
/// `rotated_ka` is the secret of each rotated method, by id, whose algorithm
/// is X25519. A document publishing an X-Wing method must name exactly one
/// rotated X25519 key-agreement key to derive it from; with none (the VTA did
/// not hold it, so did not rotate it) the X-Wing key still derives from the
/// unchanged secret and is left as it is; with more than one, which this VTA
/// never mints, the rotation is refused rather than guess.
pub(super) fn rederive_after_rotation(
    doc: &mut Value,
    did: &str,
    rotated_ka: &[(String, affinidi_tdk::secrets_resolver::secrets::Secret)],
) -> Result<(), UpdateDidWebvhError> {
    if !publishes_xwing(doc) {
        return Ok(());
    }
    let ka: Vec<String> = classical_key_agreement(doc, did)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let mut sources = rotated_ka.iter().filter(|(id, _)| ka.contains(id));
    let Some((_, secret)) = sources.next() else {
        return Ok(());
    };
    if sources.next().is_some() {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "{did} publishes an X-Wing key-agreement method beside more than one X25519 \
             key-agreement key; it is derived from one, and this rotation cannot tell which"
        )));
    }
    let multibase = crate::operations::did_webvh::xwing_key_agreement_multibase(secret)
        .map_err(|e| UpdateDidWebvhError::Library(format!("derive the X-Wing key: {e}")))?;
    set_xwing(doc, &multibase);
    Ok(())
}

/// A caller-supplied document's X-Wing methods must be the key the X25519
/// key-agreement secret this VTA holds derives — never one the caller chose.
///
/// Checked against each X25519 key-agreement method the document publishes
/// whose key record this VTA holds, in this DID's context, **for the key the
/// document publishes** (a document publishing a key the record does not hold
/// is not the VTA's key, and the VTA cannot vouch for an X-Wing key beside it).
/// The secret is reached through key custody's audited door.
#[allow(clippy::too_many_arguments)]
pub(super) async fn check_caller_document(
    doc: &Value,
    did: &str,
    context_id: &str,
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    actor: &str,
    channel: &str,
) -> Result<(), UpdateDidWebvhError> {
    if !publishes_xwing(doc) {
        return Ok(());
    }
    let mut held: Vec<KeyRecord> = Vec::new();
    for (id, published) in classical_key_agreement(doc, did) {
        let record: Option<KeyRecord> = keys_ks
            .get(store_key(&id))
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("load key record: {e}")))?;
        if let Some(record) = record
            && record.key_id == id
            && record.key_type == KeyType::X25519
            && record.context_id.as_deref() == Some(context_id)
            && record.public_key == published
        {
            held.push(record);
        }
    }
    let record = match held.as_slice() {
        [] => return Ok(()),
        [one] => one,
        _ => {
            return Err(UpdateDidWebvhError::InvalidDocument(format!(
                "{did} would publish an X-Wing key-agreement method beside more than one \
                 X25519 key-agreement key this VTA holds; it is derived from one"
            )));
        }
    };
    let key = crate::operations::key_custody::derive_record_key(
        contexts_ks,
        keys_ks,
        engine,
        audit,
        actor,
        record,
        channel,
    )
    .await
    .map_err(|e| match e {
        crate::error::AppError::Forbidden(m) => UpdateDidWebvhError::Forbidden(m),
        e => UpdateDidWebvhError::Persistence(format!("derive `{}`: {e}", record.key_id)),
    })?;
    let secret = key
        .x25519_secret()
        .map_err(|e| UpdateDidWebvhError::Library(format!("`{}`: {e}", record.key_id)))?;
    let expected = crate::operations::did_webvh::xwing_key_agreement_multibase(&secret)
        .map_err(|e| UpdateDidWebvhError::Library(format!("derive the X-Wing key: {e}")))?;
    if let Some(other) = xwing_values(doc).into_iter().find(|v| *v != expected) {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "the document's X-Wing key-agreement method publishes `{}…`, which is not the key \
             derived from `{}` (keys/_shared/0.2 CONVENTIONS §7): publish `{expected}`, or \
             leave the method out",
            other.chars().take(16).collect::<String>(),
            record.key_id
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use serde_json::json;

    const DID: &str = "did:webvh:QmScid:example.com";

    fn doc(xwing: Option<&str>) -> Value {
        let mut vms = vec![
            json!({ "id": "#key-0", "type": "Multikey", "controller": DID,
                    "publicKeyMultibase": "z6MkSigning" }),
            json!({ "id": "#key-1", "type": "Multikey", "controller": DID,
                    "publicKeyMultibase": "z6LSka" }),
        ];
        let mut ka = vec![json!("#key-1")];
        if let Some(mb) = xwing {
            vms.push(json!({ "id": "#key-2", "type": XWING_KEY_AGREEMENT_TYPE,
                             "controller": DID, "publicKeyMultibase": mb }));
            ka.push(json!("#key-2"));
        }
        json!({ "id": DID, "verificationMethod": vms, "authentication": ["#key-0"],
                "keyAgreement": ka })
    }

    fn ka_secret(byte: u8) -> Secret {
        Secret::generate_x25519(None, Some(&[byte; 32])).unwrap()
    }

    /// A rotation re-derives the published X-Wing key from the new X25519
    /// secret, and a bundle sealed v2 to it opens with the new key.
    #[test]
    fn a_rotation_republishes_the_xwing_key_the_new_secret_derives() {
        let old =
            crate::operations::did_webvh::xwing_key_agreement_multibase(&ka_secret(1)).unwrap();
        let mut d = doc(Some(&old));
        rederive_after_rotation(&mut d, DID, &[(format!("{DID}#key-1"), ka_secret(2))]).unwrap();
        let published = xwing_values(&d);
        let (sk, derived) =
            vta_sdk::sealed_transfer::derive_xwing_keypair_for_key_agreement(&[2u8; 32]);
        assert_eq!(
            published,
            vec![vta_sdk::sealed_transfer::xwing_vm::encode_public_key_multibase(&derived)]
        );
        assert_ne!(published[0], old);

        let key =
            vta_sdk::sealed_transfer::xwing_vm::decode_public_key_multibase(&published[0]).unwrap();
        let sealed = vta_sdk::sealed_transfer::hpke::seal_v2(&key, b"credential", b"aad").unwrap();
        assert_eq!(
            vta_sdk::sealed_transfer::hpke::open_v2(&sk, &sealed, b"aad").unwrap(),
            b"credential"
        );
    }

    /// A DID whose document publishes no X-Wing method gains none.
    #[test]
    fn a_rotation_adds_no_xwing_method_where_none_was_published() {
        let mut d = doc(None);
        let before = d.clone();
        rederive_after_rotation(&mut d, DID, &[(format!("{DID}#key-1"), ka_secret(2))]).unwrap();
        assert_eq!(d, before);
        assert!(!publishes_xwing(&d));
    }

    /// A rotation that did not replace the X25519 key (the VTA does not hold it)
    /// leaves the X-Wing key derived from the unchanged secret as it was.
    #[test]
    fn a_rotation_leaves_the_xwing_key_when_the_x25519_key_was_not_rotated() {
        let mb =
            crate::operations::did_webvh::xwing_key_agreement_multibase(&ka_secret(1)).unwrap();
        let mut d = doc(Some(&mb));
        rederive_after_rotation(&mut d, DID, &[(format!("{DID}#key-0"), ka_secret(2))]).unwrap();
        assert_eq!(xwing_values(&d), vec![mb]);
    }

    /// With two rotated X25519 key-agreement keys there is no telling which one
    /// the X-Wing key derives from: refused, never guessed.
    #[test]
    fn a_rotation_with_two_x25519_key_agreement_keys_is_refused() {
        let mb =
            crate::operations::did_webvh::xwing_key_agreement_multibase(&ka_secret(1)).unwrap();
        let mut d = doc(Some(&mb));
        d["verificationMethod"].as_array_mut().unwrap().push(
            json!({ "id": "#key-3", "type": "Multikey", "controller": DID,
                          "publicKeyMultibase": "z6LSka2" }),
        );
        d["keyAgreement"]
            .as_array_mut()
            .unwrap()
            .push(json!("#key-3"));
        let err = rederive_after_rotation(
            &mut d,
            DID,
            &[
                (format!("{DID}#key-1"), ka_secret(2)),
                (format!("{DID}#key-3"), ka_secret(3)),
            ],
        )
        .unwrap_err();
        assert!(
            matches!(err, UpdateDidWebvhError::InvalidDocument(_)),
            "{err:?}"
        );
    }
}
