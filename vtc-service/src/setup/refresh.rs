//! Taking over the keys of a VTC after its VTA rotated them: of a level-1
//! `did:webs` or `did:webvh`, and of a `did:webvh` that separates its keys by
//! role (level 2).
//!
//! # `did:webs`
//!
//! A level-1 `did:webs` VTC (VTI-KEY-146) signs with its key event log's one
//! key-state key. `pnm webs rotate` replaces that key, and with it the key's id
//! (`<did>#<CESR key>`), so the bundle the VTC stored at setup then names a key
//! its document no longer lists: everything it signs from then on is material a
//! verifier must refuse (VTI-KEY-042). The VTC keeps no VTA credential, so the
//! new keys reach it the way every other secret does — sealed by the operator
//! (`pnm keys bundle <context>`) to a request this VTC wrote — and
//! [`successor_bundle`] decides whether what arrived may replace the bundle.
//!
//! Two rules make the replacement safe:
//!
//! - **The resolved document is the authority.** Each key the bundle will hold
//!   must be the one the VTC's current document publishes, under the id and in
//!   the relationship it publishes it in. A bundle sealed before another
//!   rotation, or for another DID, is refused before anything is written.
//! - **The derivation root stays.** The at-rest storage key, the install-token
//!   signer and the audit key derive from the bundle's root, which for a VTC
//!   set up before any rotation is its first signing key
//!   ([`VtcKeyBundle::carry_derivation_root_to`]). The successor carries that
//!   root, so the store stays readable.
//!
//! # Level 1 `did:webvh`
//!
//! The same rules, with one difference that matters to others: the new keys take
//! the ids of the old ones (`#key-0`, `#key-1`). A verifier reads the current
//! document, so what the old key signed no longer verifies, and the old messaging
//! key cannot be kept beside the new one.
//!
//! # Level 2 `did:webvh`
//!
//! The VTC holds the document's `operational` and `messaging` keys; the VTA
//! keeps the ones that sign credentials, so what was issued stays valid. A
//! planned rotation (`vta/dids/keys/rotate`) lists the successor beside its
//! predecessor, the VTA hands the successor over once it has switched to it, and
//! retires the predecessor later. The refresh belongs between the two. Which
//! kind a VTC is, its document says: setup stores the same bundle shape for both
//! levels. The predecessor's messaging key is kept to decrypt with
//! (`super::retiring`).
//!
//! # At boot
//!
//! [`stale_signing_key`]: a `did:webs` VTC whose document no longer lists its
//! signing key refuses to start, naming the command that fixes it. A
//! `did:webvh` VTC starts, since what does not need the key still works
//! ([`stale_key_findings`]: logged, and shown by `vtc status` and the console).

use serde_json::Value;
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::keys::KeyType;
use vta_sdk::node_keys::NodeKeyIds;
use vti_common::error::AppError;

use crate::transport_capability::{Finding, FindingCode, Severity};

use super::bundle::{
    VtcKeyBundle, decode_private_multibase, ed25519_priv_codec, encode_public_multibase,
    x25519_priv_codec,
};

/// How the operator gets the new keys here, with the VTC stopped.
const TAKE_OVER: &str = "Take over the new keys with the VTC stopped: `vtc keys request`, then \
     `pnm keys bundle <context> --recipient <request>` on the admin workstation, then `vtc keys \
     refresh --bundle <file> --digest <digest>`";

/// The operator command that writes the request [`successor_bundle`]'s input
/// is sealed to. Named in every refusal that it fixes.
pub const REFRESH_COMMAND: &str = "vtc keys request";

/// What a sealed bundle means for the stored one.
#[derive(Debug)]
pub enum Refresh {
    /// The bundle holds the keys already stored: nothing to replace.
    Current,
    /// The bundle to store in place of the current one.
    Successor(Box<VtcKeyBundle>),
}

/// Which key of a role to take where the VTA hands over several that are in use.
/// At level 2 only: a `did:webs` has one of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Take {
    /// The one held now, if it is among them.
    Held,
    /// The one the document lists last, which is where the VTA puts a key it
    /// adds. Taking it again changes nothing.
    Newest,
}

/// Build the bundle that replaces `current`, from the keys the VTA sealed
/// (`secrets`) and the VTC's freshly resolved `document`.
///
/// # Errors
/// [`AppError::Validation`] when the VTC holds keys this cannot replace, the
/// bundle is for another DID, or a key it holds is not the one the document
/// publishes for its role; [`AppError::Conflict`] from
/// [`VtcKeyBundle::carry_derivation_root_to`].
pub fn successor_bundle(
    current: &VtcKeyBundle,
    secrets: &DidSecretsBundle,
    document: &Value,
    take: Take,
) -> Result<Refresh, AppError> {
    let did = current.integration_did.as_str();
    if !did.starts_with("did:webs:")
        && vta_sdk::key_assurance::separates_keys_by_role(document) != Ok(false)
    {
        return level_two_successor(current, secrets, document, take);
    }
    if current.has_key_roles() || !current.additional_signing_keys.is_empty() {
        return Err(AppError::Validation(format!(
            "{did} holds keys by role or more than one signing key; at key assurance level 1, \
             taking over rotated keys is implemented for a VTC with one signing key only"
        )));
    }
    if secrets.did != did {
        return Err(AppError::Validation(format!(
            "the bundle holds the keys of {}, not this VTC's {did}; seal this VTC's context \
             (`pnm keys bundle <context>`)",
            secrets.did
        )));
    }
    if document.get("keyRoles").is_some_and(Value::is_object) {
        return Err(AppError::Validation(format!(
            "{did}'s document now carries key roles; taking over rotated keys is implemented \
             for a level-1 did:webs VTC (VTI-KEY-146) only"
        )));
    }
    let ids = NodeKeyIds::from_document(did, document)
        .map_err(|e| AppError::Validation(format!("{did}'s document: {e}")))?;
    if ids.authentication != ids.signing {
        return Err(AppError::Validation(format!(
            "{did}'s document authenticates with {} and signs with {}; at key assurance level 1 \
             one key does both",
            ids.authentication, ids.signing
        )));
    }
    let ka_id = ids.key_agreement.clone().ok_or_else(|| {
        AppError::Validation(format!("{did}'s document lists no key agreement key"))
    })?;

    let signing = held_key(secrets, &ids.signing, KeyType::Ed25519)?;
    let ka = held_key(secrets, &ka_id, KeyType::X25519)?;

    let signing_private = decode_private_multibase(signing, ed25519_priv_codec())?;
    let signing_public = ed25519_dalek::SigningKey::from_bytes(&signing_private)
        .verifying_key()
        .to_bytes();
    let ka_private = decode_private_multibase(ka, x25519_priv_codec())?;
    let ka_public =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*ka_private)).to_bytes();
    check_published(document, did, &ids.signing, &signing_public)?;
    check_published(document, did, &ka_id, &ka_public)?;

    let mut next = VtcKeyBundle {
        integration_did: did.to_string(),
        ed25519_key_id: ids.signing.clone(),
        ed25519_public_multibase: encode_public_multibase(&signing_public, [0xed, 0x01]),
        ed25519_private_multibase: signing.to_string(),
        x25519_key_id: ka_id,
        x25519_public_multibase: encode_public_multibase(&ka_public, [0xec, 0x01]),
        x25519_private_multibase: ka.to_string(),
        additional_signing_keys: Vec::new(),
        authentication_key: None,
        derivation_root_multibase: current.derivation_root_multibase.clone(),
    };
    if next.ed25519_key_id == current.ed25519_key_id
        && next.ed25519_public_multibase == current.ed25519_public_multibase
        && next.x25519_key_id == current.x25519_key_id
        && next.x25519_public_multibase == current.x25519_public_multibase
    {
        return Ok(Refresh::Current);
    }
    current.carry_derivation_root_to(&mut next)?;
    Ok(Refresh::Successor(Box::new(next)))
}

/// [`successor_bundle`] for a `did:webvh` whose document separates its keys by
/// role: its `operational` key signs, its `messaging` key decrypts.
fn level_two_successor(
    current: &VtcKeyBundle,
    secrets: &DidSecretsBundle,
    document: &Value,
    take: Take,
) -> Result<Refresh, AppError> {
    let did = current.integration_did.as_str();
    if vta_sdk::key_assurance::separates_keys_by_role(document) != Ok(true) {
        return Err(AppError::Validation(format!(
            "the `keyRoles` or `keyAssurance` in {did}'s document cannot be read, so which key \
             does what cannot be told"
        )));
    }
    if current.has_key_roles() {
        return Err(AppError::Validation(format!(
            "the stored keys of {did} include one that signs credentials, which its VTA keeps at \
             level 2; provision this VTC its keys again from its VTA"
        )));
    }
    if secrets.did != did {
        return Err(AppError::Validation(format!(
            "the bundle holds the keys of {}, not this VTC's {did}; seal this VTC's context \
             (`pnm keys bundle <context>`)",
            secrets.did
        )));
    }
    let signing = role_key(
        secrets,
        document,
        ("operational", "authentication", KeyType::Ed25519),
        &current.ed25519_key_id,
        take,
    )?;
    let messaging = role_key(
        secrets,
        document,
        ("messaging", "keyAgreement", KeyType::X25519),
        &current.x25519_key_id,
        take,
    )?;
    if signing.public == current.ed25519_public_multibase
        && signing.id == current.ed25519_key_id
        && messaging.public == current.x25519_public_multibase
        && messaging.id == current.x25519_key_id
    {
        return Ok(Refresh::Current);
    }
    let mut next = VtcKeyBundle {
        integration_did: did.to_string(),
        ed25519_key_id: signing.id,
        ed25519_public_multibase: signing.public,
        ed25519_private_multibase: signing.private,
        x25519_key_id: messaging.id,
        x25519_public_multibase: messaging.public,
        x25519_private_multibase: messaging.private,
        // At level 2 the VTA signs credentials; the VTC has no key that does.
        additional_signing_keys: Vec::new(),
        authentication_key: None,
        derivation_root_multibase: None,
    };
    current.carry_derivation_root_to(&mut next)?;
    Ok(Refresh::Successor(Box::new(next)))
}

struct RoleKey {
    id: String,
    public: String,
    private: String,
}

/// The key of `secrets` that `document` binds to a role, in the role's
/// relationship. Of several in use, the one `take` says; if that is the one held
/// and it is not among them, the first listed.
/// The VTA hands over only keys in use, so the predecessor of a finished switch
/// is not among them.
fn role_key(
    secrets: &DidSecretsBundle,
    document: &Value,
    (role, relationship, key_type): (&str, &str, KeyType),
    held: &str,
    take: Take,
) -> Result<RoleKey, AppError> {
    let did = secrets.did.as_str();
    let related = ids(did, document.get(relationship));
    let bound: Vec<String> = ids(did, document.get("keyRoles").and_then(|r| r.get(role)))
        .into_iter()
        .filter(|id| related.contains(id))
        .collect();
    let mut found: Option<RoleKey> = None;
    for id in &bound {
        let Some(entry) = secrets
            .secrets
            .iter()
            .find(|s| s.key_id == *id && s.key_type == key_type)
        else {
            continue;
        };
        let (raw, codec) = if key_type == KeyType::Ed25519 {
            let private =
                decode_private_multibase(&entry.private_key_multibase, ed25519_priv_codec())?;
            let key = ed25519_dalek::SigningKey::from_bytes(&private).verifying_key();
            (key.to_bytes(), [0xed, 0x01])
        } else {
            let private =
                decode_private_multibase(&entry.private_key_multibase, x25519_priv_codec())?;
            let secret = x25519_dalek::StaticSecret::from(*private);
            (
                x25519_dalek::PublicKey::from(&secret).to_bytes(),
                [0xec, 0x01],
            )
        };
        check_published(document, did, id, &raw)?;
        if found.is_none() || take == Take::Newest || id == held {
            found = Some(RoleKey {
                id: id.clone(),
                public: encode_public_multibase(&raw, codec),
                private: entry.private_key_multibase.clone(),
            });
        }
    }
    found.ok_or_else(|| {
        AppError::Validation(format!(
            "the bundle holds no {key_type:?} `{role}` key that {did}'s document lists ({}). It \
             was sealed before the document changed: seal it again (`pnm keys bundle \
             <context>`). If this VTC serves its own DID log, install the current one first \
             (`cnm did-log install`)",
            bound.join(", ")
        ))
    })
}

/// The absolute ids in a relationship or role of `did`'s document.
fn ids(did: &str, entries: Option<&Value>) -> Vec<String> {
    entries
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e.as_str().or_else(|| e.get("id")?.as_str()))
        .map(|id| absolute(did, id))
        .collect()
}

fn absolute(did: &str, id: &str) -> String {
    match id.strip_prefix('#') {
        Some(fragment) => format!("{did}#{fragment}"),
        None => id.to_string(),
    }
}

/// Whether `document` lists the key `public` (multibase) for key agreement under
/// `id`, and does not mark it revoked.
pub(crate) fn publishes(document: &Value, did: &str, id: &str, public: &str) -> bool {
    let Ok((_, bytes)) = multibase::decode(public) else {
        return false;
    };
    let revoked = method(document, did, id).is_some_and(|m| m.get("revoked").is_some());
    !revoked
        && ids(did, document.get("keyAgreement"))
            .iter()
            .any(|listed| listed == id)
        && bytes.len() == 34
        && published_key(document, did, id).as_deref() == Some(&bytes[2..])
}

/// What is wrong between the keys this VTC holds and its `document`, for a
/// `did:webvh` at level 1 or 2: the same words for the log, `vtc status` and the
/// console. `messaging` is the public key it receives under.
pub(crate) fn stale_key_findings(
    did: &str,
    signing: (&str, &[u8]),
    messaging: Option<(&str, &[u8])>,
    document: &Value,
) -> Vec<Finding> {
    if did.starts_with("did:webs:")
        || vta_sdk::key_assurance::separates_keys_by_role(document).is_err()
    {
        return Vec::new();
    }
    let finding = |code, summary: &str, message: String| Finding {
        code,
        severity: Severity::Error,
        protocol: None,
        summary: summary.into(),
        message,
    };
    let mut out = Vec::new();
    let (id, key) = signing;
    if !lists_key(document, did, "authentication", key) {
        out.push(finding(
            FindingCode::SigningKeyNotListed,
            "the DID document does not list the key this VTC signs with",
            format!(
                "{did}'s document does not list the key this VTC signs with ({id}): its VTA \
                 replaced the key, and others refuse what the old one signs (VTI-KEY-042). \
                 {TAKE_OVER}"
            ),
        ));
    }
    if let Some((id, key)) = messaging
        && !lists_key(document, did, "keyAgreement", key)
    {
        out.push(finding(
            FindingCode::MessagingKeyNotListed,
            "the DID document does not list the key this VTC receives messages with",
            format!(
                "{did}'s document does not list the messaging key this VTC holds ({id}), so it \
                 cannot read what is sent to it. {TAKE_OVER}"
            ),
        ));
    }
    out
}

/// [`stale_key_findings`] for the keys in `bundle`.
pub(crate) fn stale_bundle_findings(bundle: &VtcKeyBundle, document: &Value) -> Vec<Finding> {
    let raw = |multibase: &str| {
        let (_, bytes) = multibase::decode(multibase).ok()?;
        (bytes.len() == 34).then(|| bytes[2..].to_vec())
    };
    let (Some(signing), Some(messaging)) = (
        raw(&bundle.ed25519_public_multibase),
        raw(&bundle.x25519_public_multibase),
    ) else {
        return Vec::new();
    };
    stale_key_findings(
        &bundle.integration_did,
        (&bundle.ed25519_key_id, &signing),
        Some((&bundle.x25519_key_id, &messaging)),
        document,
    )
}

/// The signing key `document` lists before the one in `bundle`, both listed: an
/// old key that is to be retired. Receivers of TSP check a signature against the
/// first Ed25519 key listed alone.
pub(crate) fn signing_key_listed_before(bundle: &VtcKeyBundle, document: &Value) -> Option<String> {
    let did = bundle.integration_did.as_str();
    if !is_level_two(did, document) {
        return None;
    }
    let (_, held) = multibase::decode(&bundle.ed25519_public_multibase).ok()?;
    let held = held.get(2..)?;
    let listed: Vec<(String, Vec<u8>)> = ids(did, document.get("authentication"))
        .into_iter()
        .filter_map(|id| published_key(document, did, &id).map(|key| (id, key)))
        .collect();
    let at = listed.iter().position(|(_, key)| key == held)?;
    (at > 0).then(|| listed[0].0.clone())
}

/// Whether `document` lists the raw key `key` in `relationship`, under any id,
/// and does not mark it revoked.
fn lists_key(document: &Value, did: &str, relationship: &str, key: &[u8]) -> bool {
    ids(did, document.get(relationship)).iter().any(|id| {
        published_key(document, did, id).as_deref() == Some(key)
            && method(document, did, id).is_some_and(|m| m.get("revoked").is_none())
    })
}

/// Whether a VTC with this `document` signs credentials with its own key: at key
/// assurance level 1. Above it the VTA signs them, with a key a refresh leaves alone.
pub(crate) fn signs_credentials(document: &Value) -> bool {
    vta_sdk::key_assurance::separates_keys_by_role(document) == Ok(false)
}

/// Whether `document` publishes the signing key of `bundle` under the id the bundle
/// gives it, for signing credentials.
pub(crate) fn signs_with(bundle: &VtcKeyBundle, document: &Value) -> bool {
    let did = bundle.integration_did.as_str();
    multibase::decode(&bundle.ed25519_public_multibase).is_ok_and(|(_, key)| {
        key.len() == 34
            && published_key(document, did, &bundle.ed25519_key_id).as_deref() == Some(&key[2..])
            && lists_key(document, did, "assertionMethod", &key[2..])
    })
}

fn is_level_two(did: &str, document: &Value) -> bool {
    !did.starts_with("did:webs:")
        && vta_sdk::key_assurance::separates_keys_by_role(document) == Ok(true)
}

/// Why `bundle`'s signing key no longer signs for `document`, or `None` when
/// the document still publishes it under the id the bundle stores.
///
/// Judged for a level-1 `did:webs` alone, whose key ids are its keys (`<did>#<CESR
/// key>`), so that a rotation changes them. A `did:webvh` is judged by
/// [`stale_key_findings`].
pub fn stale_signing_key(bundle: &VtcKeyBundle, document: &Value) -> Option<String> {
    let did = bundle.integration_did.as_str();
    if !did.starts_with("did:webs:") || bundle.has_key_roles() {
        return None;
    }
    let stored = bundle.ed25519_key_id.as_str();
    // A document that now separates its keys by role is not one a level-1
    // bundle can sign for, whatever key it lists first: no rotation to take
    // over, a different kind of identity.
    if vta_sdk::key_assurance::separates_keys_by_role(document) != Ok(false) {
        return Some(format!(
            "{did}'s document now separates its keys by role (key assurance level 2 or 3), or its \
             `keyRoles` / `keyAssurance` cannot be read, and this VTC holds a level-1 bundle \
             ({stored}): a verifier refuses what that key signs for it. Provision this VTC a \
             key-role bundle from its VTA"
        ));
    }
    // The signing key alone: whether the VTC can authenticate is not what this
    // compares. A document that gives none is not one the stored key is known
    // to sign for: stale, never silently current.
    let signing = match NodeKeyIds::signing_from_document(did, document) {
        Ok(signing) => signing,
        Err(e) => {
            return Some(format!(
                "{did}'s document gives no signing key ({e}), so the key this VTC holds \
                 ({stored}) is not listed, and a verifier refuses what it signs (VTI-KEY-042)"
            ));
        }
    };
    let public =
        vta_sdk::did_key::decode_ed25519_public_key_multibase(&bundle.ed25519_public_multibase)
            .ok()?;
    let published = published_key(document, did, stored);
    if signing == stored && published.as_deref() == Some(&public) {
        return None;
    }
    if signing == stored {
        return Some(format!(
            "{did}'s document lists {stored} but does not publish the key this VTC holds under \
             it, so a verifier refuses what this VTC signs (VTI-KEY-042). Its keys and its \
             document disagree: provision this VTC its keys again from its VTA"
        ));
    }
    Some(format!(
        "{did}'s document signs with {signing}, not the key this VTC holds ({stored}): its VTA \
         rotated the key (`pnm webs rotate`), and a verifier refuses what the retired key signs \
         (VTI-KEY-042). Take over the new keys with the VTC stopped: `{REFRESH_COMMAND}`, then \
         `pnm keys bundle <context> --recipient <request>` on the admin workstation, then `vtc \
         keys refresh --bundle <file> --digest <digest>`"
    ))
}

/// The private key `secrets` holds for `id`, of `key_type`.
fn held_key<'a>(
    secrets: &'a DidSecretsBundle,
    id: &str,
    key_type: KeyType,
) -> Result<&'a str, AppError> {
    let entry = secrets
        .secrets
        .iter()
        .find(|s| s.key_id == id)
        .ok_or_else(|| {
            AppError::Validation(format!(
                "the bundle holds no key {id}, which {}'s document publishes: it was sealed \
                 before the document changed, or for another rotation; seal it again \
                 (`pnm keys bundle <context>`)",
                secrets.did
            ))
        })?;
    if entry.key_type != key_type {
        return Err(AppError::Validation(format!(
            "the bundle's key {id} is {:?}, not {key_type:?}",
            entry.key_type
        )));
    }
    Ok(&entry.private_key_multibase)
}

fn check_published(document: &Value, did: &str, id: &str, public: &[u8]) -> Result<(), AppError> {
    match published_key(document, did, id) {
        Some(published) if published == public => Ok(()),
        Some(_) => Err(AppError::Validation(format!(
            "the bundle's key {id} is not the key {did}'s document publishes under that id"
        ))),
        None => Err(AppError::Validation(format!(
            "{did}'s document lists {id} but carries no public key for it that this VTC can read"
        ))),
    }
}

/// The verification method `document` gives `id`.
fn method<'a>(document: &'a Value, did: &str, id: &str) -> Option<&'a Value> {
    document
        .get("verificationMethod")?
        .as_array()?
        .iter()
        .find(|m| {
            m.get("id")
                .and_then(Value::as_str)
                .is_some_and(|m| absolute(did, m) == id)
        })
}

/// The raw public key `document` publishes under `id` (`publicKeyJwk` of an
/// OKP key, or `publicKeyMultibase` with its two-byte multicodec prefix).
fn published_key(document: &Value, did: &str, id: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let vm = method(document, did, id)?;
    if let Some(x) = vm
        .get("publicKeyJwk")
        .and_then(|jwk| jwk.get("x"))
        .and_then(Value::as_str)
    {
        return base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(x)
            .ok();
    }
    let multibase = vm.get("publicKeyMultibase").and_then(Value::as_str)?;
    let (_, bytes) = multibase::decode(multibase).ok()?;
    (bytes.len() == 34).then(|| bytes[2..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::bundle::bundle_from_raw;
    use crate::setup::bundle::level_one_tests::{KA, SIGNING, level_one_vtc_controlled};
    use affinidi_did_webs::{DidWebs, complete_rotation, prepare_rotation};
    use affinidi_keri::controller::{KeySigner, NextKey, Rotation};
    use affinidi_keri_core::threshold::Threshold;
    use affinidi_keri_crypto::Signer;
    use vta_sdk::did_secrets::SecretEntry;

    /// The pre-rotated successor of the fixture's signing key.
    const NEXT: [u8; 32] = [0x43; 32];

    struct Rotated {
        did: String,
        before: Value,
        after: Value,
    }

    /// The level-1 VTC of `level_one_tests`, before and after its VTA rotated
    /// the key-state key to the committed successor.
    fn rotated() -> Rotated {
        let (did, before, prior, state) = level_one_vtc_controlled();
        let successor = Signer::new("A", NEXT.to_vec()).unwrap();
        let after_next = Signer::new("A", vec![0x44; 32]).unwrap();
        let mut pending = prepare_rotation(
            &did,
            &prior,
            &state,
            &[successor.public_key().unwrap()],
            &Rotation::new(
                Threshold::Simple(1),
                vec![NextKey::PublicKey(after_next.public_key().unwrap())],
                Threshold::Simple(1),
            ),
        )
        .unwrap();
        pending.sign_with(&successor as &dyn KeySigner).unwrap();
        let rotated = complete_rotation(&did, &prior, pending).unwrap();
        let after = serde_json::to_value(
            affinidi_did_webs::resolve_from_artifacts(
                &DidWebs::parse(&did).unwrap(),
                &rotated.artifacts().keri_cesr,
                None,
            )
            .unwrap(),
        )
        .unwrap();
        Rotated { did, before, after }
    }

    /// The bundle setup stored, named by the document before the rotation.
    fn stored(did: &str, before: &Value) -> VtcKeyBundle {
        let ids = NodeKeyIds::from_document(did, before).unwrap();
        let mut bundle = bundle_from_raw(did, &SIGNING, &KA);
        bundle.ed25519_key_id = ids.signing;
        bundle.x25519_key_id = ids.key_agreement.unwrap();
        bundle
    }

    fn entry(id: &str, key_type: KeyType, raw: &[u8; 32]) -> SecretEntry {
        let codec = match key_type {
            KeyType::Ed25519 => ed25519_priv_codec(),
            _ => x25519_priv_codec(),
        };
        SecretEntry {
            key_id: id.to_string(),
            key_type,
            private_key_multibase: crate::setup::bundle::encode_private_multibase(raw, codec),
        }
    }

    /// What `pnm keys bundle` seals after the rotation: the keys the new
    /// document lists, under its ids.
    fn sealed_after(did: &str, after: &Value) -> DidSecretsBundle {
        let ids = NodeKeyIds::from_document(did, after).unwrap();
        DidSecretsBundle {
            did: did.to_string(),
            secrets: vec![
                entry(&ids.signing, KeyType::Ed25519, &NEXT),
                entry(&ids.key_agreement.unwrap(), KeyType::X25519, &KA),
            ],
        }
    }

    #[test]
    fn vti_key_042_a_rotated_key_is_taken_over_and_the_root_kept() {
        let r = rotated();
        let current = stored(&r.did, &r.before);
        let Refresh::Successor(next) = successor_bundle(
            &current,
            &sealed_after(&r.did, &r.after),
            &r.after,
            Take::Held,
        )
        .unwrap() else {
            panic!("a rotated key is a successor");
        };
        let ids = NodeKeyIds::from_document(&r.did, &r.after).unwrap();
        assert_eq!(next.ed25519_key_id, ids.signing);
        assert_ne!(next.ed25519_key_id, current.ed25519_key_id);
        assert_eq!(next.key_role_ids(&r.did), Some(ids));
        // Everything encrypted at rest derives as it did before.
        assert_eq!(*next.derivation_root().unwrap(), SIGNING);
        assert_eq!(stale_signing_key(&next, &r.after), None);
        // And the boot check refused the bundle it replaces.
        let stale = stale_signing_key(&current, &r.after).expect("the stored key is retired");
        assert!(stale.contains(REFRESH_COMMAND), "{stale}");
    }

    #[test]
    fn the_keys_already_held_are_current() {
        let r = rotated();
        let current = stored(&r.did, &r.before);
        let ids = NodeKeyIds::from_document(&r.did, &r.before).unwrap();
        let same = DidSecretsBundle {
            did: r.did.clone(),
            secrets: vec![
                entry(&ids.signing, KeyType::Ed25519, &SIGNING),
                entry(&ids.key_agreement.unwrap(), KeyType::X25519, &KA),
            ],
        };
        assert!(matches!(
            successor_bundle(&current, &same, &r.before, Take::Held).unwrap(),
            Refresh::Current
        ));
        assert_eq!(stale_signing_key(&current, &r.before), None);
    }

    /// A bundle sealed before the rotation names a key the document no longer
    /// lists: refused, with the command that seals a current one.
    #[test]
    fn a_bundle_older_than_the_document_is_refused() {
        let r = rotated();
        let current = stored(&r.did, &r.before);
        let ids = NodeKeyIds::from_document(&r.did, &r.before).unwrap();
        let old = DidSecretsBundle {
            did: r.did.clone(),
            secrets: vec![
                entry(&ids.signing, KeyType::Ed25519, &SIGNING),
                entry(&ids.key_agreement.unwrap(), KeyType::X25519, &KA),
            ],
        };
        let err = successor_bundle(&current, &old, &r.after, Take::Held).unwrap_err();
        assert!(err.to_string().contains("pnm keys bundle"), "{err}");
    }

    /// A key under the document's id that is not the key it publishes there.
    #[test]
    fn a_key_the_document_does_not_publish_is_refused() {
        let r = rotated();
        let current = stored(&r.did, &r.before);
        let mut forged = sealed_after(&r.did, &r.after);
        forged.secrets[0] = entry(
            &forged.secrets[0].key_id.clone(),
            KeyType::Ed25519,
            &[7; 32],
        );
        let err = successor_bundle(&current, &forged, &r.after, Take::Held).unwrap_err();
        assert!(err.to_string().contains("is not the key"), "{err}");
    }

    #[test]
    fn another_dids_keys_are_refused() {
        let r = rotated();
        let current = stored(&r.did, &r.before);
        let mut other = sealed_after(&r.did, &r.after);
        other.did = "did:webs:other.example:EAbc".into();
        let err = successor_bundle(&current, &other, &r.after, Take::Held).unwrap_err();
        assert!(err.to_string().contains("not this VTC's"), "{err}");
    }

    #[test]
    fn a_document_that_lists_no_key_gives_nothing_to_take_over() {
        let current = bundle_from_raw("did:webvh:QmX:vtc.example", &SIGNING, &KA);
        let secrets = DidSecretsBundle {
            did: current.integration_did.clone(),
            secrets: Vec::new(),
        };
        let err =
            successor_bundle(&current, &secrets, &serde_json::json!({}), Take::Held).unwrap_err();
        assert!(err.to_string().contains("no signing key"), "{err}");
        assert_eq!(stale_signing_key(&current, &serde_json::json!({})), None);
        // Nor one whose key roles cannot be read: it is never taken for level 1.
        let err = successor_bundle(
            &current,
            &secrets,
            &serde_json::json!({ "keyRoles": "none" }),
            Take::Held,
        )
        .unwrap_err();
        assert!(err.to_string().contains("cannot be read"), "{err}");
    }

    // ── did:webvh at level 1 ────────────────────────────────────────────

    /// A level 1 document: one signing key and one for messages, whose ids a
    /// rotation keeps.
    fn level_one(signing: &SecretEntry, messaging: &SecretEntry) -> Value {
        serde_json::json!({
            "id": WEBVH,
            "verificationMethod": [
                { "id": signing.key_id, "type": "Multikey", "controller": WEBVH,
                  "publicKeyMultibase": public(signing) },
                { "id": messaging.key_id, "type": "Multikey", "controller": WEBVH,
                  "publicKeyMultibase": public(messaging) },
            ],
            "authentication": [signing.key_id],
            "assertionMethod": [signing.key_id],
            "keyAgreement": [messaging.key_id],
        })
    }

    #[test]
    fn a_level_1_did_webvh_takes_over_keys_under_the_same_ids() {
        let current = bundle_from_raw(WEBVH, &SIGNING, &KA);
        let (signing, messaging) = (
            webvh_key("key-0", KeyType::Ed25519, &NEXT),
            webvh_key("key-1", KeyType::X25519, &NEXT_KA),
        );
        let document = level_one(&signing, &messaging);
        // Before it takes them over, others refuse what it signs: that is reported.
        let findings = stale_bundle_findings(&current, &document);
        let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
        assert_eq!(
            codes,
            [
                FindingCode::SigningKeyNotListed,
                FindingCode::MessagingKeyNotListed
            ]
        );

        let secrets = sealed(&[&signing, &messaging]);
        let Refresh::Successor(next) =
            successor_bundle(&current, &secrets, &document, Take::Held).unwrap()
        else {
            panic!("the keys changed");
        };
        assert_eq!(next.ed25519_key_id, current.ed25519_key_id);
        assert_eq!(next.x25519_key_id, current.x25519_key_id);
        assert_eq!(next.ed25519_public_multibase, public(&signing));
        assert_eq!(next.x25519_public_multibase, public(&messaging));
        // What derives from the old signing key goes on deriving from it.
        assert_eq!(*next.derivation_root().unwrap(), SIGNING);
        assert!(stale_bundle_findings(&next, &document).is_empty());
        assert!(matches!(
            successor_bundle(&next, &secrets, &document, Take::Held).unwrap(),
            Refresh::Current
        ));
    }

    #[test]
    fn a_level_1_did_webvh_takes_no_key_its_document_does_not_publish() {
        let current = bundle_from_raw(WEBVH, &SIGNING, &KA);
        let (signing, messaging) = (
            webvh_key("key-0", KeyType::Ed25519, &NEXT),
            webvh_key("key-1", KeyType::X25519, &NEXT_KA),
        );
        // The ids are the same before and after, so only the keys tell the two apart.
        let old = (
            webvh_key("key-0", KeyType::Ed25519, &SIGNING),
            webvh_key("key-1", KeyType::X25519, &KA),
        );
        let err = successor_bundle(
            &current,
            &sealed(&[&old.0, &old.1]),
            &level_one(&signing, &messaging),
            Take::Held,
        )
        .unwrap_err();
        assert!(err.to_string().contains("is not the key"), "{err}");
    }

    // ── did:webvh at level 2 ────────────────────────────────────────────

    const WEBVH: &str = "did:webvh:QmX:vtc.example";
    const NEXT_KA: [u8; 32] = [0x45; 32];

    fn webvh_key(id: &str, key_type: KeyType, raw: &[u8; 32]) -> SecretEntry {
        entry(&format!("{WEBVH}#{id}"), key_type, raw)
    }

    fn public(entry: &SecretEntry) -> String {
        let bundle = if entry.key_type == KeyType::Ed25519 {
            let raw = decode_private_multibase(&entry.private_key_multibase, ed25519_priv_codec());
            let key = ed25519_dalek::SigningKey::from_bytes(&raw.unwrap()).verifying_key();
            (key.to_bytes(), [0xed, 0x01])
        } else {
            let raw = decode_private_multibase(&entry.private_key_multibase, x25519_priv_codec());
            let key = x25519_dalek::StaticSecret::from(*raw.unwrap());
            (x25519_dalek::PublicKey::from(&key).to_bytes(), [0xec, 0x01])
        };
        encode_public_multibase(&bundle.0, bundle.1)
    }

    /// A level-2 document that lists `keys`, in their order, by role.
    fn level_two(keys: &[&SecretEntry]) -> Value {
        let of = |t: KeyType| -> Vec<&str> {
            let listed = keys.iter().filter(|k| k.key_type == t);
            listed.map(|k| k.key_id.as_str()).collect()
        };
        let (operational, messaging) = (of(KeyType::Ed25519), of(KeyType::X25519));
        let methods: Vec<Value> = keys
            .iter()
            .map(|k| {
                serde_json::json!({
                    "id": k.key_id, "type": "Multikey", "controller": WEBVH,
                    "publicKeyMultibase": public(k),
                })
            })
            .collect();
        serde_json::json!({
            "id": WEBVH,
            "verificationMethod": methods,
            "authentication": operational,
            "keyAgreement": messaging,
            "keyRoles": { "operational": operational, "messaging": messaging },
        })
    }

    struct Keys {
        old_op: SecretEntry,
        old_msg: SecretEntry,
        new_op: SecretEntry,
        new_msg: SecretEntry,
    }

    fn keys() -> Keys {
        Keys {
            old_op: webvh_key("op-1", KeyType::Ed25519, &SIGNING),
            old_msg: webvh_key("msg-1", KeyType::X25519, &KA),
            new_op: webvh_key("op-2", KeyType::Ed25519, &NEXT),
            new_msg: webvh_key("msg-2", KeyType::X25519, &NEXT_KA),
        }
    }

    fn sealed(keys: &[&SecretEntry]) -> DidSecretsBundle {
        DidSecretsBundle {
            did: WEBVH.into(),
            secrets: keys.iter().map(|k| (*k).clone()).collect(),
        }
    }

    /// What setup stored for the old keys.
    fn held(k: &Keys) -> VtcKeyBundle {
        let mut bundle = bundle_from_raw(WEBVH, &SIGNING, &KA);
        bundle.ed25519_key_id = k.old_op.key_id.clone();
        bundle.x25519_key_id = k.old_msg.key_id.clone();
        bundle.derivation_root_multibase =
            Some(multibase::encode(multibase::Base::Base58Btc, [0x46; 32]));
        bundle
    }

    /// Old and new are listed, the VTA hands over the new: both are taken, and
    /// the store's key stays.
    #[test]
    fn a_level_2_vtc_takes_over_the_keys_its_vta_switched_to() {
        let k = keys();
        let current = held(&k);
        let overlap = level_two(&[&k.old_op, &k.new_op, &k.old_msg, &k.new_msg]);
        let Refresh::Successor(next) = successor_bundle(
            &current,
            &sealed(&[&k.new_op, &k.new_msg]),
            &overlap,
            Take::Held,
        )
        .unwrap() else {
            panic!("the VTA switched to other keys");
        };
        assert_eq!(next.ed25519_key_id, k.new_op.key_id);
        assert_eq!(next.ed25519_public_multibase, public(&k.new_op));
        assert_eq!(next.x25519_key_id, k.new_msg.key_id);
        assert_eq!(next.x25519_public_multibase, public(&k.new_msg));
        assert_eq!(
            *next.derivation_root().unwrap(),
            *current.derivation_root().unwrap()
        );
        // Neither is stale while both are listed.
        for bundle in [&current, &*next] {
            assert!(stale_bundle_findings(bundle, &overlap).is_empty());
        }
    }

    /// Before the switch the VTA hands over the keys held already.
    #[test]
    fn a_level_2_vtc_keeps_the_keys_still_in_use() {
        let k = keys();
        let overlap = level_two(&[&k.old_op, &k.new_op, &k.old_msg, &k.new_msg]);
        assert!(matches!(
            successor_bundle(
                &held(&k),
                &sealed(&[&k.old_op, &k.old_msg]),
                &overlap,
                Take::Held
            )
            .unwrap(),
            Refresh::Current
        ));
        // So does a VTC that is handed both, in any order.
        for both in [
            sealed(&[&k.new_op, &k.old_op, &k.new_msg, &k.old_msg]),
            sealed(&[&k.old_op, &k.new_op, &k.old_msg, &k.new_msg]),
        ] {
            assert!(matches!(
                successor_bundle(&held(&k), &both, &overlap, Take::Held).unwrap(),
                Refresh::Current
            ));
        }
        let new_first = level_two(&[&k.new_op, &k.old_op, &k.new_msg, &k.old_msg]);
        let all = sealed(&[&k.new_op, &k.old_op, &k.new_msg, &k.old_msg]);
        assert!(matches!(
            successor_bundle(&held(&k), &all, &new_first, Take::Held).unwrap(),
            Refresh::Current
        ));
    }

    /// One role rotated, the other as it was.
    #[test]
    fn a_level_2_vtc_takes_over_one_role_alone() {
        let k = keys();
        let document = level_two(&[&k.old_op, &k.old_msg, &k.new_msg]);
        let Refresh::Successor(next) = successor_bundle(
            &held(&k),
            &sealed(&[&k.old_op, &k.new_msg]),
            &document,
            Take::Held,
        )
        .unwrap() else {
            panic!("the messaging key is a new one");
        };
        assert_eq!(next.ed25519_key_id, k.old_op.key_id);
        assert_eq!(next.x25519_key_id, k.new_msg.key_id);
    }

    /// Never a key the document does not list, or lists as another key.
    #[test]
    fn a_level_2_vtc_takes_no_key_its_document_does_not_list() {
        let k = keys();
        let new = sealed(&[&k.new_op, &k.new_msg]);
        let unpublished = level_two(&[&k.old_op, &k.old_msg]);
        let err = successor_bundle(&held(&k), &new, &unpublished, Take::Held).unwrap_err();
        assert!(err.to_string().contains("pnm keys bundle"), "{err}");
        // One of the two is not enough.
        let half = level_two(&[&k.old_op, &k.new_op, &k.old_msg]);
        assert!(successor_bundle(&held(&k), &new, &half, Take::Held).is_err());

        let other = webvh_key("op-2", KeyType::Ed25519, &[7; 32]);
        let document = level_two(&[&other, &k.new_msg]);
        let err = successor_bundle(&held(&k), &new, &document, Take::Held).unwrap_err();
        assert!(err.to_string().contains("is not the key"), "{err}");
    }

    #[test]
    fn a_level_2_vtc_holds_a_stale_key_once_it_is_removed_or_revoked() {
        let k = keys();
        let both = [
            FindingCode::SigningKeyNotListed,
            FindingCode::MessagingKeyNotListed,
        ];
        let removed = level_two(&[&k.new_op, &k.new_msg]);
        let found = stale_bundle_findings(&held(&k), &removed);
        assert_eq!(found.iter().map(|f| f.code).collect::<Vec<_>>(), both);
        assert!(found.iter().all(|f| f.severity == Severity::Error));
        assert!(
            found
                .iter()
                .all(|f| f.message.contains(REFRESH_COMMAND)
                    && f.message.contains("vtc keys refresh"))
        );

        // Still published, and out of what it was used for.
        let mut unused = level_two(&[&k.old_op, &k.new_op, &k.old_msg, &k.new_msg]);
        for relationship in ["authentication", "keyAgreement"] {
            unused[relationship].as_array_mut().unwrap().remove(0);
        }
        let found = stale_bundle_findings(&held(&k), &unused);
        assert_eq!(found.iter().map(|f| f.code).collect::<Vec<_>>(), both);
        let old = public(&k.old_msg);
        assert!(!publishes(&unused, WEBVH, &k.old_msg.key_id, &old));

        let mut revoked = level_two(&[&k.old_op, &k.new_op, &k.old_msg, &k.new_msg]);
        for method in [0, 2] {
            revoked["verificationMethod"][method]["revoked"] = "2026-12-01T00:00:00Z".into();
        }
        let found = stale_bundle_findings(&held(&k), &revoked);
        assert_eq!(found.iter().map(|f| f.code).collect::<Vec<_>>(), both);
        // Nothing refuses the start of such a VTC.
        assert_eq!(stale_signing_key(&held(&k), &removed), None);
    }

    /// Added keys are taken on request, all of them, and again without effect.
    #[test]
    fn a_level_2_vtc_takes_the_newest_key_when_asked() {
        let k = keys();
        let document = level_two(&[&k.old_op, &k.new_op, &k.old_msg, &k.new_msg]);
        let all = sealed(&[&k.new_op, &k.old_op, &k.new_msg, &k.old_msg]);
        let Refresh::Successor(next) =
            successor_bundle(&held(&k), &all, &document, Take::Newest).unwrap()
        else {
            panic!("there are newer keys");
        };
        assert_eq!(next.ed25519_key_id, k.new_op.key_id);
        assert_eq!(next.x25519_key_id, k.new_msg.key_id);
        // The old signing key is named until it is retired, and only once
        // another is held.
        assert_eq!(signing_key_listed_before(&held(&k), &document), None);
        assert_eq!(
            signing_key_listed_before(&next, &document),
            Some(k.old_op.key_id.clone())
        );
        let retired = level_two(&[&k.new_op, &k.new_msg]);
        assert_eq!(signing_key_listed_before(&next, &retired), None);
        for take in [Take::Newest, Take::Held] {
            assert!(matches!(
                successor_bundle(&next, &all, &document, take).unwrap(),
                Refresh::Current
            ));
        }
        // One key added: the other role stays as it is.
        let document = level_two(&[&k.old_op, &k.new_op, &k.old_msg]);
        let handed = sealed(&[&k.old_op, &k.new_op, &k.old_msg]);
        let Refresh::Successor(next) =
            successor_bundle(&held(&k), &handed, &document, Take::Newest).unwrap()
        else {
            panic!("there is a newer signing key");
        };
        assert_eq!(next.ed25519_key_id, k.new_op.key_id);
        assert_eq!(next.x25519_key_id, k.old_msg.key_id);
    }

    /// A raise can leave the one key of level 1 under its old id.
    #[test]
    fn a_key_listed_under_another_id_is_not_stale() {
        let k = keys();
        let mut current = held(&k);
        current.ed25519_key_id = format!("{WEBVH}#key-0");
        let document = level_two(&[&k.old_op, &k.old_msg]);
        assert!(stale_bundle_findings(&current, &document).is_empty());
    }

    /// The replaced messaging key goes on decrypting exactly as long as the
    /// document lists it and does not mark it revoked.
    #[tokio::test]
    async fn a_replaced_messaging_key_is_kept_while_the_document_lists_it() {
        use crate::setup::retiring;
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap();
        let ks = store.keyspace("community").unwrap();
        let k = keys();
        let overlap = level_two(&[&k.old_op, &k.new_op, &k.old_msg, &k.new_msg]);
        assert!(
            retiring::usable(&ks, WEBVH, &overlap)
                .await
                .unwrap()
                .is_empty()
        );

        retiring::keep(&ks, &held(&k)).await.unwrap();
        retiring::keep(&ks, &held(&k)).await.unwrap();
        let kept = retiring::usable(&ks, WEBVH, &overlap).await.unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].id, k.old_msg.key_id);
        assert_eq!(kept[0].get_private_bytes(), KA);

        let mut revoked = overlap.clone();
        revoked["verificationMethod"][2]["revoked"] = "2026-12-01T00:00:00Z".into();
        assert!(
            retiring::usable(&ks, WEBVH, &revoked)
                .await
                .unwrap()
                .is_empty()
        );
        // Deleted, not passed over.
        assert!(
            retiring::usable(&ks, WEBVH, &overlap)
                .await
                .unwrap()
                .is_empty()
        );

        retiring::keep(&ks, &held(&k)).await.unwrap();
        let after = level_two(&[&k.new_op, &k.new_msg]);
        assert!(
            retiring::usable(&ks, WEBVH, &after)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(retiring::ids(&ks).await.unwrap().is_empty());
    }
}
