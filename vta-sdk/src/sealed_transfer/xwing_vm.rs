//! The X-Wing key-agreement verification method, `XWingKeyAgreementKey2026`
//! (`keys/_shared/0.2` CONVENTIONS §7).
//!
//! A DID that wants to receive secrets under the post-quantum sealed transfer
//! v2 publishes its X-Wing encapsulation key in its DID document, under
//! `keyAgreement`, as a method of this type. Its `publicKeyMultibase` is `z`
//! followed by the base58btc encoding of the **raw** 1216-byte key, with no
//! multicodec prefix: the multicodec table has no X-Wing code, and borrowing
//! `mlkem-768-pub` would describe the key as something it is not.
//!
//! A method is found by its `type`, never by its `#id` fragment, which is a
//! label. A sender that finds one checks it (§7.2) and, when it fails, does not
//! fall back to the classical key: the recipient asked for the post-quantum
//! seal, and a document altered so that the method fails would otherwise
//! downgrade the seal unseen. [`find_xwing_key_agreement`] returns the failure
//! as an error for exactly that reason.

use serde_json::Value;

use super::hpke::{XWING_PUBLIC_KEY_LEN, XWingPublicKey};

/// The verification-method `type` (§7.1).
pub const XWING_KEY_AGREEMENT_TYPE: &str = "XWingKeyAgreementKey2026";

/// The IRI VTI defines [`XWING_KEY_AGREEMENT_TYPE`] as. A document listing an
/// X-Wing method defines the term in its own `@context` (§7.1), as
/// `{"XWingKeyAgreementKey2026": "<this IRI>"}`.
pub const XWING_KEY_AGREEMENT_TERM_IRI: &str = "https://w3id.org/vti#XWingKeyAgreementKey2026";

/// An X-Wing key-agreement method that failed the checks of §7.2.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("X-Wing key-agreement method {id}: {reason}")]
pub struct InvalidXWingMethod {
    /// The method's `id`, or `<no id>`.
    pub id: String,
    /// Which check failed.
    pub reason: String,
}

/// `publicKeyMultibase` for an X-Wing key: `z` + base58btc of the raw key.
pub fn encode_public_key_multibase(key: &XWingPublicKey) -> String {
    multibase::encode(multibase::Base::Base58Btc, key.as_bytes())
}

/// Parse a `publicKeyMultibase` written by [`encode_public_key_multibase`]: it
/// begins with `z` and decodes, as base58btc, to exactly 1216 bytes that are
/// an X-Wing encapsulation key.
pub fn decode_public_key_multibase(text: &str) -> Result<XWingPublicKey, String> {
    if !text.starts_with('z') {
        return Err("publicKeyMultibase must be base58btc (begin with `z`)".into());
    }
    let (_, bytes) = multibase::decode(text).map_err(|e| format!("publicKeyMultibase: {e}"))?;
    if bytes.len() != XWING_PUBLIC_KEY_LEN {
        return Err(format!(
            "publicKeyMultibase decodes to {} bytes, not the {XWING_PUBLIC_KEY_LEN} of an \
             X-Wing key",
            bytes.len()
        ));
    }
    XWingPublicKey::from_bytes(&bytes).map_err(|e| e.to_string())
}

/// The verification method `vm`, checked as an X-Wing key-agreement method of
/// `did` (§7.2 items 2 and 3).
pub fn parse_xwing_method(did: &str, vm: &Value) -> Result<XWingPublicKey, InvalidXWingMethod> {
    let id = vm
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("<no id>")
        .to_string();
    let fail = |reason: String| InvalidXWingMethod {
        id: id.clone(),
        reason,
    };
    if vm.get("type").and_then(Value::as_str) != Some(XWING_KEY_AGREEMENT_TYPE) {
        return Err(fail(format!("type is not {XWING_KEY_AGREEMENT_TYPE}")));
    }
    match vm.get("controller").and_then(Value::as_str) {
        Some(c) if same_did(c, did) => {}
        Some(c) => return Err(fail(format!("controller {c} is not {did}"))),
        None => return Err(fail("no controller".into())),
    }
    let mb = vm
        .get("publicKeyMultibase")
        .and_then(Value::as_str)
        .ok_or_else(|| fail("no publicKeyMultibase".into()))?;
    decode_public_key_multibase(mb).map_err(fail)
}

/// The first X-Wing key-agreement method of a resolved DID document, in
/// `keyAgreement` order (§7.3), checked as §7.2 requires.
///
/// - `Ok(Some((id, key)))`: the document publishes one, and it passed.
/// - `Ok(None)`: it publishes none; a sender may use the X25519 key.
/// - `Err(_)`: the first one it publishes failed a check. The caller **must
///   not** fall back to a classical key: refuse instead (§7.2).
///
/// Methods are matched by `type`, never by `#id`. A method of the type that is
/// listed only under `verificationMethod`, or under another relationship, is
/// not a key-agreement key and is not considered (§7.2 item 1).
pub fn find_xwing_key_agreement(
    doc: &Value,
) -> Result<Option<(String, XWingPublicKey)>, InvalidXWingMethod> {
    let Some(did) = doc.get("id").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(entries) = doc.get("keyAgreement").and_then(Value::as_array) else {
        return Ok(None);
    };
    for entry in entries {
        let vm = match entry {
            Value::String(reference) => match lookup(doc, did, reference) {
                Some(vm) => vm,
                None => continue,
            },
            Value::Object(_) => entry,
            _ => continue,
        };
        if vm.get("type").and_then(Value::as_str) != Some(XWING_KEY_AGREEMENT_TYPE) {
            continue;
        }
        let id = vm
            .get("id")
            .and_then(Value::as_str)
            .map(|id| absolute(did, id))
            .unwrap_or_default();
        return parse_xwing_method(did, vm).map(|key| Some((id, key)));
    }
    Ok(None)
}

/// The `verificationMethod` entry a `keyAgreement` reference names.
fn lookup<'a>(doc: &'a Value, did: &str, reference: &str) -> Option<&'a Value> {
    let target = absolute(did, reference);
    doc.get("verificationMethod")?
        .as_array()?
        .iter()
        .find(|vm| {
            vm.get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| crate::did_scid::same_reference(&absolute(did, id), &target))
        })
}

fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

/// Two DIDs are the same controller when they are the same reference, a
/// `did:scid` `src` ignored (VTI-KEY-163).
fn same_did(a: &str, b: &str) -> bool {
    crate::did_scid::same_reference(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed_transfer::derive_xwing_keypair_for_key_agreement;
    use serde_json::json;

    const DID: &str = "did:webvh:QmExample:example.com";

    fn key() -> XWingPublicKey {
        derive_xwing_keypair_for_key_agreement(&[4u8; 32]).1
    }

    fn method(mb: &str) -> Value {
        json!({
            "id": format!("{DID}#xwing-0"),
            "type": XWING_KEY_AGREEMENT_TYPE,
            "controller": DID,
            "publicKeyMultibase": mb,
        })
    }

    #[test]
    fn the_multibase_round_trips_and_has_no_multicodec_prefix() {
        let k = key();
        let mb = encode_public_key_multibase(&k);
        assert!(mb.starts_with('z'));
        let (_, raw) = multibase::decode(&mb).unwrap();
        assert_eq!(raw.as_slice(), k.as_bytes().as_slice());
        assert_eq!(decode_public_key_multibase(&mb).unwrap(), k);
    }

    #[test]
    fn a_published_method_is_found_by_type_through_a_reference() {
        let k = key();
        let doc = json!({
            "id": DID,
            "verificationMethod": [
                { "id": format!("{DID}#key-1"), "type": "Multikey", "controller": DID,
                  "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc" },
                method(&encode_public_key_multibase(&k)),
            ],
            "keyAgreement": [format!("{DID}#key-1"), "#xwing-0"],
        });
        let (id, found) = find_xwing_key_agreement(&doc).unwrap().expect("published");
        assert_eq!(id, format!("{DID}#xwing-0"));
        assert_eq!(found, k);
    }

    #[test]
    fn the_fragment_is_a_label_not_a_type() {
        let doc = json!({
            "id": DID,
            "keyAgreement": [{
                "id": format!("{DID}#xwing-0"),
                "type": "Multikey",
                "controller": DID,
                "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
            }],
        });
        assert_eq!(find_xwing_key_agreement(&doc).unwrap(), None);
    }

    #[test]
    fn a_method_outside_key_agreement_is_not_a_key_agreement_key() {
        let doc = json!({
            "id": DID,
            "verificationMethod": [method(&encode_public_key_multibase(&key()))],
            "assertionMethod": ["#xwing-0"],
        });
        assert_eq!(find_xwing_key_agreement(&doc).unwrap(), None);
    }

    #[test]
    fn a_method_of_the_wrong_length_is_an_error_not_an_absence() {
        let short = multibase::encode(multibase::Base::Base58Btc, [7u8; 1184]);
        let doc = json!({ "id": DID, "keyAgreement": [method(&short)] });
        let err = find_xwing_key_agreement(&doc).unwrap_err();
        assert!(err.reason.contains("1184 bytes"), "{err}");
    }

    #[test]
    fn a_method_controlled_by_another_did_is_an_error() {
        let mut vm = method(&encode_public_key_multibase(&key()));
        vm["controller"] = json!("did:webvh:QmOther:example.org");
        let doc = json!({ "id": DID, "keyAgreement": [vm] });
        assert!(find_xwing_key_agreement(&doc).is_err());
    }

    #[test]
    fn a_method_not_in_base58btc_is_an_error() {
        let k = key();
        let b64 = multibase::encode(multibase::Base::Base64Url, k.as_bytes());
        let doc = json!({ "id": DID, "keyAgreement": [method(&b64)] });
        assert!(find_xwing_key_agreement(&doc).is_err());
    }
}
