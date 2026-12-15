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
//!   derives, listed after the X25519 key ([`check_caller_document`]);
//! - **`xwingKeyAgreement`** (`vta/webvh/dids/update/1.2`) lists or removes
//!   the method by name, the VTA deriving the key ([`apply`]).
//!
//! Without them a rotation would leave a stale X-Wing key published: a sender
//! would seal to a key nobody can open any more, and the holder, which refuses
//! a v1 answer while it publishes an X-Wing key, could read neither.

use serde_json::Value;
use vta_sdk::keys::{KeyRecord, KeyType};
use vta_sdk::sealed_transfer::xwing_vm::{XWING_KEY_AGREEMENT_TERM_IRI, XWING_KEY_AGREEMENT_TYPE};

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

/// The X-Wing key `record`'s secret derives (update 1.2, "The derived key"),
/// as `publicKeyMultibase`. The secret is reached through key custody.
async fn derived_from(
    record: &KeyRecord,
    custody: &Custody<'_>,
) -> Result<String, UpdateDidWebvhError> {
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
    crate::operations::did_webvh::xwing_key_agreement_multibase(&secret)
        .map_err(|e| UpdateDidWebvhError::Library(format!("derive the X-Wing key: {e}")))
}

/// Whether every X-Wing method `doc` references under `keyAgreement` comes
/// after every other `keyAgreement` entry. A stack that takes the first entry
/// decoding as X25519 without checking `type` could otherwise take the X-Wing
/// key, whose raw bytes carry no multicodec prefix (update 1.2, "Why after
/// every X25519 method"; CONVENTIONS §7.3).
fn xwing_listed_last(doc: &Value, did: &str) -> bool {
    let xwing = xwing_ids(doc, did);
    let ka = key_agreement_ids(doc, did);
    let first_xwing = ka.iter().position(|id| xwing.contains(id));
    let last_other = ka.iter().rposition(|id| !xwing.contains(id));
    match (first_xwing, last_other) {
        (Some(x), Some(o)) => x > o,
        _ => true,
    }
}

/// The absolute ids of every X-Wing method `doc` defines.
pub(super) fn xwing_ids(doc: &Value, did: &str) -> Vec<String> {
    methods(doc)
        .into_iter()
        .filter(|vm| is_xwing(vm))
        .filter_map(|vm| vm.get("id")?.as_str().map(|id| absolute(did, id)))
        .collect()
}

/// A caller-supplied document's X-Wing methods must be the key the X25519
/// key-agreement secret this VTA holds derives — never one the caller chose —
/// and must come after every other key-agreement entry (update 1.2 consumer
/// item 4, for every version this handler serves).
///
/// The key is checked against the X25519 key-agreement method whose record
/// this VTA holds ([`held_key_agreement`]). A document whose X25519 key the
/// VTA does not hold yet — a rotation's, which derived the X-Wing key from the
/// new secret itself — is not checked for the key.
pub(super) async fn check_caller_document(
    doc: &Value,
    did: &str,
    custody: &Custody<'_>,
) -> Result<(), UpdateDidWebvhError> {
    if !publishes_xwing(doc) {
        return Ok(());
    }
    if !xwing_listed_last(doc, did) {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "the document lists an X-Wing key-agreement method before an X25519 one; list \
             every XWingKeyAgreementKey2026 method under keyAgreement after every other \
             entry (vta/webvh/dids/update/1.2, keys/_shared/0.2 CONVENTIONS §7.3), or send \
             xwingKeyAgreement: true and let {did}'s agent place it"
        )));
    }
    let held = held_key_agreement(doc, did, custody).await?;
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
    let expected = derived_from(record, custody).await?;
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

/// Apply `xwingKeyAgreement` to `doc`, the document of `did`
/// (`vta/webvh/dids/update/1.2`, "What the consumer does" items 2 and 3).
///
/// - `list == true`: derive the X-Wing key from the one X25519 key-agreement
///   secret this VTA holds for the document (else `xwingKeyUnavailable`);
///   remove every X-Wing method publishing another key, with its references;
///   add a method publishing the derived key unless one does; list it under
///   `keyAgreement` after every other entry; and define the term in
///   `@context`.
/// - `list == false`: remove every X-Wing method, every reference to one, and
///   the term from `@context`; everything else is left as it was.
pub(super) async fn apply(
    doc: &mut Value,
    did: &str,
    list: bool,
    custody: &Custody<'_>,
) -> Result<(), UpdateDidWebvhError> {
    if !list {
        let ids = xwing_ids(doc, did);
        remove_methods(doc, did, &ids);
        undefine_term(doc);
        return Ok(());
    }
    let held = held_key_agreement(doc, did, custody).await?;
    let [record] = held.as_slice() else {
        return Err(UpdateDidWebvhError::XwingKeyUnavailable(format!(
            "{did}'s document lists {} X25519 key-agreement methods whose secret this VTA \
             holds; the X-Wing key is derived from exactly one",
            held.len()
        )));
    };
    let derived = derived_from(record, custody).await?;
    let stale: Vec<String> = methods(doc)
        .into_iter()
        .filter(|vm| is_xwing(vm))
        .filter(|vm| vm.get("publicKeyMultibase").and_then(Value::as_str) != Some(&derived))
        .filter_map(|vm| vm.get("id")?.as_str().map(|id| absolute(did, id)))
        .collect();
    remove_methods(doc, did, &stale);
    if xwing_values(doc).is_empty() {
        add_method(doc, did, &derived);
    } else if !key_agreement_ids(doc, did)
        .iter()
        .any(|id| xwing_ids(doc, did).contains(id))
    {
        // Defined, but not referenced under keyAgreement: reference it.
        if let Some(id) = xwing_ids(doc, did).into_iter().next() {
            push_key_agreement(doc, Value::String(id));
        }
    }
    move_xwing_last(doc, did);
    define_term(doc);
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

/// Add an X-Wing method publishing `multibase`, under an id the document does
/// not use, referenced under `keyAgreement`.
fn add_method(doc: &mut Value, did: &str, multibase: &str) {
    let used: Vec<String> = methods(doc)
        .into_iter()
        .filter_map(|vm| vm.get("id")?.as_str().map(|id| absolute(did, id)))
        .collect();
    let id = (0..)
        .map(|n| format!("{did}#key-{n}"))
        .find(|id| !used.contains(id))
        .expect("an unbounded range has an unused id");
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    let vms = obj
        .entry("verificationMethod")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(vms) = vms {
        vms.push(serde_json::json!({
            "id": id,
            "type": XWING_KEY_AGREEMENT_TYPE,
            "controller": did,
            "publicKeyMultibase": multibase,
        }));
    }
    push_key_agreement(doc, Value::String(id));
}

fn push_key_agreement(doc: &mut Value, entry: Value) {
    if let Some(obj) = doc.as_object_mut()
        && let Value::Array(ka) = obj
            .entry("keyAgreement")
            .or_insert_with(|| Value::Array(Vec::new()))
    {
        ka.push(entry);
    }
}

/// Reorder `keyAgreement` so every X-Wing entry comes after every other one,
/// each group keeping its order.
fn move_xwing_last(doc: &mut Value, did: &str) {
    let xwing = xwing_ids(doc, did);
    if let Some(Value::Array(ka)) = doc.get_mut("keyAgreement") {
        let (mut others, last): (Vec<Value>, Vec<Value>) = ka
            .drain(..)
            .partition(|e| entry_id(e, did).is_none_or(|id| !xwing.contains(&id)));
        others.extend(last);
        *ka = others;
    }
}

/// Whether a `@context` entry is an object defining the X-Wing term.
fn defines_term(entry: &Value) -> bool {
    entry
        .as_object()
        .is_some_and(|o| o.contains_key(XWING_KEY_AGREEMENT_TYPE))
}

/// Define the X-Wing term in `@context` unless an entry already does.
fn define_term(doc: &mut Value) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    let term = serde_json::json!({ XWING_KEY_AGREEMENT_TYPE: XWING_KEY_AGREEMENT_TERM_IRI });
    match obj.get_mut("@context") {
        Some(Value::Array(entries)) => {
            if !entries.iter().any(defines_term) {
                entries.push(term);
            }
        }
        Some(single) => {
            if !defines_term(single) {
                let first = single.take();
                *single = Value::Array(vec![first, term]);
            }
        }
        None => {
            obj.insert(
                "@context".into(),
                serde_json::json!(["https://www.w3.org/ns/did/v1", term]),
            );
        }
    }
}

/// Remove the X-Wing term from every `@context` object, dropping an object it
/// leaves empty.
fn undefine_term(doc: &mut Value) {
    let Some(ctx) = doc.get_mut("@context") else {
        return;
    };
    match ctx {
        Value::Array(entries) => {
            for entry in entries.iter_mut() {
                if let Value::Object(o) = entry {
                    o.remove(XWING_KEY_AGREEMENT_TYPE);
                }
            }
            entries.retain(|e| !matches!(e, Value::Object(o) if o.is_empty()));
        }
        Value::Object(o) => {
            o.remove(XWING_KEY_AGREEMENT_TYPE);
        }
        _ => {}
    }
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

    /// Removal drops the method, every reference to it and the term, leaving
    /// the X25519 key and every other context entry (update 1.2 item 3).
    #[test]
    fn removal_drops_the_method_its_references_and_the_term() {
        let mut d = doc(Some("zXWing"));
        d["@context"] = json!([
            "https://www.w3.org/ns/did/v1",
            { XWING_KEY_AGREEMENT_TYPE: XWING_KEY_AGREEMENT_TERM_IRI },
            { "other": "https://example.com/other" }
        ]);
        let ids = xwing_ids(&d, DID);
        remove_methods(&mut d, DID, &ids);
        undefine_term(&mut d);
        assert!(!publishes_xwing(&d));
        assert_eq!(d["keyAgreement"], json!(["#key-1"]));
        assert_eq!(
            d["@context"],
            json!([
                "https://www.w3.org/ns/did/v1",
                { "other": "https://example.com/other" }
            ])
        );
    }

    /// An added method gets an unused id, is referenced under keyAgreement,
    /// and an X-Wing entry listed first is moved after the X25519 key
    /// (update 1.2 item 2, "Why after every X25519 method").
    #[test]
    fn an_added_method_is_listed_after_the_x25519_key_under_an_unused_id() {
        let mut d = doc(None);
        add_method(&mut d, DID, "zDerived");
        let ids = xwing_ids(&d, DID);
        // `#key-0` and `#key-1` are taken.
        assert_eq!(ids, vec![format!("{DID}#key-2")]);
        assert!(xwing_listed_last(&d, DID));
        d["keyAgreement"].as_array_mut().unwrap().reverse();
        assert!(!xwing_listed_last(&d, DID));
        move_xwing_last(&mut d, DID);
        assert!(xwing_listed_last(&d, DID));
        assert_eq!(key_agreement_ids(&d, DID).len(), 2);
    }

    /// The term is defined once, whatever shape `@context` has.
    #[test]
    fn the_term_is_defined_once_in_any_context_shape() {
        for ctx in [
            json!("https://www.w3.org/ns/did/v1"),
            json!(["https://www.w3.org/ns/did/v1"]),
            json!({ "@vocab": "https://example.com/" }),
        ] {
            let mut d = json!({ "@context": ctx, "id": DID });
            define_term(&mut d);
            define_term(&mut d);
            let entries = d["@context"].as_array().unwrap();
            assert_eq!(entries.iter().filter(|e| defines_term(e)).count(), 1, "{d}");
        }
    }
}
