//! What a new `did:webvh` may name its own keys.
//!
//! The document a DID is created with, a caller's or a template's, decides its
//! verification-method ids, and each key record is stored under the id of the
//! method that carries its key (`document::minted_vm_ids`). An id is therefore
//! held to one rule: a method that carries one of the new DID's keys is a
//! method of the new DID.
//!
//! The DID is not known until its first log entry is made, so the rule is
//! checked twice, by comparing the DID an id names and never its text prefix:
//!
//! - **Before a key is made or anything is stored**, on the document as given,
//!   or the template rendered with stand-ins for the keys ([`check_template`],
//!   [`check_document`]). The new DID can only be written there as `{DID}`, as
//!   a DID with the `{SCID}` placeholder in it, or left out (`#key-0`): its
//!   SCID is a digest of the document, so a DID written out is another one.
//! - **Before anything is stored**, on the document as published
//!   ([`check_published`]), against the DID it turned out to be.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use vta_sdk::contexts::ContextRecord;
use vta_sdk::did_scid::{SCID_VH_PREFIX, WEBVH_PREFIX, scid_of, src, strip_src};
use vta_sdk::did_templates::{DidTemplate, DidTemplateRecord, TemplateVars};

use super::document::{MintedVmIds, public_jwk, same_jwk_key};
use crate::config::AppConfig;
use crate::error::AppError;
use crate::keys;
use crate::store::KeyspaceHandle;

/// The relationships a method can be embedded in.
const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// The stand-in for a key not made yet, as a multibase string and in a JWK.
const PENDING_KEY: &str = "zPendingKeyOfTheNewDid";

/// The verification methods `document` defines: declared, or embedded in a
/// relationship.
pub(crate) fn defined_methods(document: &Value) -> impl Iterator<Item = &Value> {
    std::iter::once("verificationMethod")
        .chain(RELATIONSHIPS)
        .filter_map(|field| document.get(field)?.as_array())
        .flatten()
        .filter(|entry| entry.is_object())
}

/// Whether two multibase strings are one key. The same key can be written in
/// more than one base.
pub(crate) fn same_multikey(a: &str, b: &str) -> bool {
    a == b
        || matches!(
            (vta_sdk::bounded_multibase::decode(a), vta_sdk::bounded_multibase::decode(b)),
            (Ok((_, a)), Ok((_, b))) if a == b
        )
}

/// Whether `document`, rendered with stand-ins for the new DID's keys, states
/// anything about keys but those: another verification method or key in one, a
/// relationship of another method, or a controller that is not the new DID.
pub(super) fn names_another_key(document: &Value) -> bool {
    let list = |member: &str| match document.get(member) {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(Value::Null) | None => Vec::new(),
        Some(one) => vec![one],
    };
    let of_new_did =
        |c: Option<&Value>| c.is_none_or(|c| c.as_str().is_some_and(names_the_new_did));
    let is_own = |method: &Value| {
        let mut keys = method
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, _)| {
                name.starts_with("publicKey")
                    || *name == "blockchainAccountId"
                    || *name == "ethereumAddress"
            });
        carries_pending(method)
            && of_new_did(method.get("controller"))
            && keys.all(|(name, value)| match name.as_str() {
                "publicKeyMultibase" => value == PENDING_KEY,
                "publicKeyJwk" => {
                    value.get("x").is_some_and(|x| x == PENDING_KEY) && value.get("y").is_none()
                }
                _ => false,
            })
    };
    // `#key-0` and `{DID}#key-0` are one method.
    let own_id = |id: &str| {
        id.split_once('#')
            .filter(|(did, _)| names_the_new_did(did))
            .map(|(_, fragment)| fragment.to_string())
    };
    let mut own = BTreeSet::new();
    for method in list("verificationMethod") {
        if !is_own(method) {
            return true;
        }
        own.extend(method.get("id").and_then(Value::as_str).and_then(own_id));
    }
    let stated_elsewhere = RELATIONSHIPS
        .iter()
        .flat_map(|r| list(r))
        .any(|entry| match entry {
            Value::String(id) => own_id(id).is_none_or(|fragment| !own.contains(&fragment)),
            embedded => !is_own(embedded),
        });
    stated_elsewhere || list("controller").into_iter().any(|c| !of_new_did(Some(c)))
}

/// Whether `method` carries the public key `public_multibase`, as a multikey or
/// as a JWK.
pub(crate) fn carries(method: &Value, public_multibase: &str) -> bool {
    method
        .get("publicKeyMultibase")
        .and_then(Value::as_str)
        .is_some_and(|published| same_multikey(published, public_multibase))
        || method.get("publicKeyJwk").is_some_and(|published| {
            public_jwk(public_multibase).is_ok_and(|jwk| same_jwk_key(published, &jwk))
        })
}

fn carries_pending(method: &Value) -> bool {
    method.get("publicKeyMultibase").and_then(Value::as_str) == Some(PENDING_KEY)
        || method.pointer("/publicKeyJwk/x").and_then(Value::as_str) == Some(PENDING_KEY)
}

/// The DID a method id names and its fragment; `None` for an id that is not a
/// DID with one plain fragment.
///
/// `@` is refused with the rest: a record id ending in `@…` is the history of
/// a key, or one a rotation staged.
fn split_id(id: &str) -> Option<(&str, &str)> {
    let (did, fragment) = id.split_once('#')?;
    let plain = |c: char| c.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:/?%".contains(c);
    (!fragment.is_empty() && fragment.chars().all(plain)).then_some((did, fragment))
}

/// Whether `did`, as written before the DID exists, can only be the new DID.
fn names_the_new_did(did: &str) -> bool {
    if did.is_empty() || did == "{DID}" {
        return true;
    }
    if let Some(rest) = did.strip_prefix(WEBVH_PREFIX) {
        return rest.starts_with("{SCID}:");
    }
    // `strip_src` drops the locator, the one query a did:scid may have.
    strip_src(did).strip_prefix(SCID_VH_PREFIX) == Some("{SCID}")
}

fn refused(id: Option<&str>) -> AppError {
    AppError::Validation(format!(
        "the document gives a key of the new DID the method id `{}`, which is not one of the new \
         DID's; name its methods `{{DID}}#<name>`, with letters, digits and `-._~` in the name",
        id.unwrap_or_default().escape_debug()
    ))
}

fn check(
    document: &Value,
    carries_own_key: impl Fn(&Value) -> bool,
    is_new_did: impl Fn(&str) -> bool,
) -> Result<(), AppError> {
    for method in defined_methods(document).filter(|m| carries_own_key(m)) {
        let id = method.get("id").and_then(Value::as_str);
        if !id
            .and_then(split_id)
            .is_some_and(|(did, _)| is_new_did(did))
        {
            return Err(refused(id));
        }
    }
    Ok(())
}

/// Hold `document`, not yet created with, to the rule for the public keys
/// `own`.
pub(super) fn check_document(document: &Value, own: &[&str]) -> Result<(), AppError> {
    check(
        document,
        |method| own.iter().any(|key| carries(method, key)),
        names_the_new_did,
    )
}

/// Hold the document as published to the rule: `did` is the new DID.
pub(super) fn check_published(document: &Value, did: &str, own: &[&str]) -> Result<(), AppError> {
    let scid = scid_of(did);
    check(
        document,
        |method| own.iter().any(|key| carries(method, key)),
        |named| {
            named.is_empty()
                || named == did
                || (named.starts_with(SCID_VH_PREFIX)
                    && scid.is_some()
                    && scid_of(named) == scid
                    && (!named.contains('?') || src(named).is_some()))
        },
    )
}

/// Hold what `record` renders to the rule, before a key is made: rendered as
/// [`create_did_webvh`](super::create_did_webvh) renders it, with stand-ins for
/// the keys. What it answers is whether that document names a key, or a use of
/// one, that this VTA does not make for the new DID.
pub(super) fn check_template(
    record: &DidTemplateRecord,
    vars: &std::collections::HashMap<String, Value>,
    slots: &[&str],
    config: &AppConfig,
    ctx: &ContextRecord,
) -> Result<bool, AppError> {
    let mut pending = TemplateVars::new();
    for (name, value) in vars {
        pending.insert(name.clone(), value.clone());
    }
    pending.insert_string("DID", "{DID}");
    let jwk = json!({ "kty": "OKP", "crv": "Ed25519", "x": PENDING_KEY });
    let slot_vars = slots
        .iter()
        .flat_map(|s| [DidTemplate::slot_var(s), DidTemplate::slot_var_jwk(s)]);
    for var in [
        "SIGNING_KEY_MB",
        "SIGNING_KEY_JWK",
        "KA_KEY_MB",
        "KA_KEY_JWK",
    ]
    .into_iter()
    .map(String::from)
    .chain(slot_vars)
    {
        if var.ends_with("_JWK") {
            pending.insert(var, jwk.clone());
        } else {
            pending.insert_string(var, PENDING_KEY);
        }
    }
    if let Some(vta_did) = &config.vta_did {
        pending.insert_string("VTA_DID", vta_did.clone());
    }
    if let Some(vta_url) = &config.public_url {
        pending.insert_string("VTA_URL", vta_url.clone());
    }
    pending.insert_string("CONTEXT_ID", ctx.id.clone());
    if let Some(did) = &ctx.did {
        pending.insert_string("CONTEXT_DID", did.clone());
    }
    pending.insert_string("NOW", vta_sdk::tt_time::now_rfc3339_offset());
    let rendered = record.template.render(&pending).map_err(|e| {
        AppError::Validation(format!(
            "template '{}' render failed: {e}",
            record.template.name
        ))
    })?;
    check(&rendered, carries_pending, names_the_new_did)?;
    Ok(names_another_key(&rendered))
}

/// The record id of the key-agreement key, and hold every id the new DID's
/// records take to be another: two keys stored as one is one of them lost.
///
/// A key the document does not publish has no id there and takes the usual one;
/// where the document gave that name to another of the DID's keys, it takes the
/// next `#key-N` the document leaves free.
pub(super) fn settle_record_ids(
    ids: &mut MintedVmIds,
    did: &str,
    has_ka: bool,
    other_ids: &[String],
) -> Result<String, AppError> {
    let ka = match &ids.key_agreement {
        Some(id) => id.clone(),
        None => {
            let usual = format!("{did}#key-1");
            let taken =
                ids.signing == usual || ids.additional_signing.values().any(|id| *id == usual);
            if has_ka && taken {
                let next = ids.next_fragment_id;
                ids.next_fragment_id += 1;
                format!("{did}#key-{next}")
            } else {
                usual
            }
        }
    };
    let mut seen = BTreeSet::new();
    let all = std::iter::once(&ids.signing)
        .chain(has_ka.then_some(&ka))
        .chain(ids.additional_signing.values())
        .chain(other_ids);
    for id in all {
        if !seen.insert(id) {
            return Err(AppError::Validation(format!(
                "the document gives two of the new DID's keys the name `{}`; give each its own",
                id.escape_debug()
            )));
        }
    }
    Ok(ka)
}

/// The public keys a DID is created with.
pub(super) fn own_public_keys<'a>(
    derived: &'a keys::DerivedEntityKeys,
    more: &'a [keys::DerivedSlotKey],
) -> Vec<&'a str> {
    [derived.signing_pub.as_str(), derived.ka_pub.as_str()]
        .into_iter()
        .chain(
            derived
                .additional_signing
                .iter()
                .chain(more)
                .map(|k| k.public_multibase.as_str()),
        )
        .filter(|key| !key.is_empty())
        .collect()
}

/// Whether `key_id` is recorded already as this key, in this context.
pub(super) async fn recorded_as(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    public_key: &str,
    context_id: &str,
) -> Result<bool, AppError> {
    let stored: Option<keys::KeyRecord> = keys_ks.get(keys::store_key(key_id)).await?;
    Ok(stored.is_some_and(|r| {
        r.public_key == public_key
            && r.context_id.as_deref() == Some(context_id)
            && r.status == keys::KeyStatus::Active
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A document names another key wherever it says anything about keys but
    /// those the new DID gets.
    #[test]
    fn a_document_names_the_keys_of_the_new_did_or_another() {
        let own = json!({
            "id": "{DID}", "controller": "{DID}",
            "verificationMethod": [
                { "id": "{DID}#key-0", "controller": "{DID}", "publicKeyMultibase": PENDING_KEY },
                { "id": "#key-1", "publicKeyJwk": { "kty": "OKP", "x": PENDING_KEY } },
            ],
            "authentication": ["{DID}#key-0", "#key-0"],
            "keyAgreement": ["{DID}#key-1"],
            "service": [{ "id": "{DID}#s", "type": "X", "serviceEndpoint": "https://a.example" }],
        });
        assert!(!names_another_key(&own));
        assert!(!names_another_key(&json!({ "id": "{DID}" })));
        let other = "did:key:zOther";
        let method = "did:key:zOther#zOther";
        for (at, value) in [
            ("/controller", json!(other)),
            ("/controller", json!(["{DID}", other])),
            ("/verificationMethod/0/controller", json!(other)),
            ("/verificationMethod/0/publicKeyMultibase", json!("zOther")),
            ("/verificationMethod/1/publicKeyJwk/x", json!("other")),
            ("/verificationMethod/1", json!(method)),
            ("/authentication", json!(method)),
            ("/authentication/1", json!(method)),
            ("/authentication/1", json!("{DID}#other")),
            (
                "/authentication/1",
                json!({ "id": "{DID}#a", "publicKeyMultibase": "zOther" }),
            ),
        ] {
            let mut document = own.clone();
            *document.pointer_mut(at).unwrap() = value.clone();
            assert!(names_another_key(&document), "{at}: {value}");
        }
        for more in ["publicKeyJwk", "publicKeyHex", "blockchainAccountId"] {
            let mut document = own.clone();
            document["verificationMethod"][0][more] = json!("other");
            assert!(names_another_key(&document), "{more}");
        }
        let mut document = own;
        document["capabilityInvocation"] = json!([method]);
        assert!(names_another_key(&document));
    }
}
