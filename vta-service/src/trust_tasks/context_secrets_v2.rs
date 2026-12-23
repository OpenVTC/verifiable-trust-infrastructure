//! `vta/contexts/secrets/2.0`: a context DID's private keys, sealed with
//! sealed transfer v3 to the request's single-use ML-KEM-1024 `sealingKey`,
//! under the additive capability `context-secrets-release` (VTI-CTX-030 –
//! 037).
//!
//! The specification's recipient order (Conformance items 1 – 7), before
//! anything is returned:
//!
//! 1. The key: `sealingKey` decodes to an ML-KEM-1024 encapsulation key that
//!    passes the FIPS 203 §7.2 check, and has not been presented with another
//!    document `id` (its SHA-256 is recorded against the first `id`,
//!    `sealing-key:` in the sealed-nonce keyspace). A caller whose DID document
//!    lists ML-DSA authentication methods signed with one. Else
//!    `sealingKeyInvalid` (the signer: `permissionDenied`). Nothing about any
//!    context is read before this.
//! 2. – 6. [`decide_v2`]: entitlement and the binding (`permissionDenied`, the
//!    caller's one answer), then `notFound`, `failedPrecondition`,
//!    `notReleasable`, then the capability's own conditions (the same
//!    `permissionDenied`).
//! 7. The response fits: an upper bound of the sealed bundle and of the signed
//!    response document, computed from the planned keys' types before any key
//!    is loaded, against `sealedSecrets`' 131072 characters and
//!    `maxDocumentBytes` (196608). Else `responseTooLarge`, with nothing loaded
//!    and nothing to discard.
//!
//! Then [`deliver`] records the holder of record, loads each key through the
//! export door and audits the release; the cleartext is sealed v3 to
//! `sealingKey` under `PinnedOnly` and the spine signs the response.
//!
//! The task is dispatched through the policy gate like every consequential
//! task, so an approval rule on its URI applies on top of the entry's
//! `stepUp`. Its response is never recorded (`Discloses::Secret`), and a
//! duplicate document is evaluated anew ([`super::reissued_on_redelivery`]):
//! entitlement again, the DID's current keys, sealed to the same key — never a
//! stored copy, so a key withdrawn since is never re-delivered (*Retries*).

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask};
use vti_specs::vta::contexts::secrets::v2_0 as t;

use super::helpers::{TrustTaskOutcome, reject_declared, reject_with, success_response};
use crate::auth::AuthClaims;
use crate::operations::context_secrets_release::{Refused, decide_v2, deliver};
use crate::server::AppState;

/// `sealedSecrets`' bound, in characters.
const MAX_SEALED_SECRETS: usize = 131_072;
/// `maxDocumentBytes.response`.
const MAX_RESPONSE_DOCUMENT: usize = 196_608;
/// Room for everything in the signed response document but the payload's
/// members: the envelope (`id`, `type`, `issuer`, `recipient`, `issuedAt`,
/// `threadId`) and the VTA's proof, an ML-DSA-87 signature at its largest
/// (4,627 bytes, about 6,320 base58 characters) with its verification method
/// and timestamps.
const ENVELOPE_AND_PROOF_RESERVE: usize = 16_384;

/// Handler for `spec/vta/contexts/secrets/2.0`.
pub(super) async fn handle_secrets(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: t::Payload = match super::helpers::parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    // 1. The key, then the signer, before anything about a context.
    let key = match vta_sdk::sealed_transfer::MlKem1024PublicKey::from_multibase(
        req.sealing_key.as_str(),
    ) {
        Ok(k) => k,
        Err(e) => {
            return reject_declared(
                &doc,
                t::error_codes::SEALING_KEY_INVALID,
                format!("sealingKey is not a valid ML-KEM-1024 encapsulation key: {e}"),
            );
        }
    };
    if let Err(why) = super::external::require_post_quantum_signer(state, &doc, &auth.did).await {
        return reject_with(&doc, RejectReason::PermissionDenied { reason: why });
    }
    match claim_sealing_key(state, req.sealing_key.as_str(), &doc.id.to_string()).await {
        Ok(true) => {}
        Ok(false) => {
            return reject_declared(
                &doc,
                t::error_codes::SEALING_KEY_INVALID,
                "this sealingKey was presented with another request; make a new key for \
                 each request",
            );
        }
        Err(e) => {
            tracing::warn!("the sealingKey record could not be read or written: {e}");
            return reject_with(
                &doc,
                RejectReason::InternalError {
                    reason: "the request could not be recorded".into(),
                },
            );
        }
    }

    // 2. – 6.
    let node_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_default();
    let deps = super::contexts::export_deps(state);
    let channel = super::keys::export_channel();
    let plan = match decide_v2(&deps, auth, req.id.as_str(), channel, &node_did).await {
        Ok(plan) => plan,
        Err(refused) => return reject_refused(&doc, refused),
    };

    // 7. The response fits, bounded before any key is loaded.
    let producer = producer_assertion(&node_did);
    let planned = plan
        .keys()
        .iter()
        .map(|k| (k.kid(), &k.record().key_type, k.is_staged()));
    if let Err(why) = fits(plan.did(), plan.bundle_version(), planned, &producer) {
        tracing::info!(context = %plan.context_id(), did = %plan.did(), "{why}");
        return reject_too_large(&doc);
    }

    #[cfg(feature = "webvh")]
    {
        let released = match deliver(&deps, auth, plan).await {
            Ok(r) => r,
            Err(refused) => return reject_refused(&doc, refused),
        };
        let sealed = match seal(state, &key, producer, &released.payload).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(did = %released.did, "sealing the released keys failed: {e}");
                return reject_with(
                    &doc,
                    RejectReason::InternalError {
                        reason: "the release could not be sealed".into(),
                    },
                );
            }
        };
        let response: Result<t::Response, _> = serde_json::from_value(serde_json::json!({
            "did": released.did,
            "bundleVersion": released.bundle_version,
            "bundleDigest": released.digest,
            "sealedSecrets": sealed,
        }));
        match response {
            Ok(r) => success_response(&doc, r),
            Err(e) => reject_with(
                &doc,
                RejectReason::InternalError {
                    reason: format!("the response does not match its schema: {e}"),
                },
            ),
        }
    }
    #[cfg(not(feature = "webvh"))]
    {
        let _ = (key, plan);
        reject_refused(&doc, Refused::Internal)
    }
}

/// Conformance item 7's refusal: nothing was loaded, so nothing is discarded.
fn reject_too_large(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    reject_declared(
        doc,
        t::error_codes::RESPONSE_TOO_LARGE,
        "the keys of this context's DID do not fit one vta/contexts/secrets/2.0 response",
    )
}

/// A [`Refused`] as 2.0 declares it.
fn reject_refused(doc: &TrustTask<Value>, refused: Refused) -> TrustTaskOutcome {
    match refused {
        Refused::PermissionDenied(answer) => {
            reject_with(doc, RejectReason::PermissionDenied { reason: answer })
        }
        Refused::StepUpRequired => reject_with(
            doc,
            RejectReason::PermissionDenied {
                reason: "vta/contexts/secrets: this entry requires a step-up for the release"
                    .into(),
            },
        ),
        Refused::NotFound => reject_declared(
            doc,
            t::error_codes::NOT_FOUND,
            "vta/contexts/secrets: context not found",
        ),
        Refused::FailedPrecondition => reject_declared(
            doc,
            t::error_codes::FAILED_PRECONDITION,
            "vta/contexts/secrets: the context has no DID whose keys may be used",
        ),
        Refused::NotReleasable => reject_declared(
            doc,
            t::error_codes::NOT_RELEASABLE,
            "vta/contexts/secrets: the DID holds key material this VTA does not release",
        ),
        // `Refused` is the operation's; a code it adds later is an internal
        // error here until 2.0 declares it.
        _ => reject_with(
            doc,
            RejectReason::InternalError {
                reason: "vta/contexts/secrets: the release failed".into(),
            },
        ),
    }
}

/// Record `sealing_key`'s SHA-256 against `doc_id`, the first document it was
/// presented with: `Ok(true)` for that document (a duplicate of it included),
/// `Ok(false)` for any other (Conformance items 1 and 9). A compare-and-set, so
/// two documents racing with one key cannot both pass.
async fn claim_sealing_key(
    state: &AppState,
    sealing_key: &str,
    doc_id: &str,
) -> Result<bool, crate::error::AppError> {
    use sha2::{Digest, Sha256};
    let raw = multibase::decode(sealing_key)
        .map(|(_, b)| b)
        .unwrap_or_else(|_| sealing_key.as_bytes().to_vec());
    let key = format!("sealing-key:{}", hex::encode(Sha256::digest(&raw)));
    let ks = &state.sealed_nonces_ks;
    if let Some(first) = ks.get_raw(key.clone()).await? {
        return Ok(first == doc_id.as_bytes());
    }
    let mut batch = vti_common::store::Batch::new();
    batch.require_absent(key.clone());
    batch.insert_raw(key.clone(), doc_id.as_bytes().to_vec());
    if ks.apply_batch(batch).await?.is_applied() {
        return Ok(true);
    }
    Ok(ks
        .get_raw(key)
        .await?
        .is_some_and(|first| first == doc_id.as_bytes()))
}

/// The `PinnedOnly` assertion 2.0 requires: the response's proof is the anchor
/// the producer trusts the bundle by (Conformance item 10).
fn producer_assertion(node_did: &str) -> vta_sdk::sealed_transfer::ProducerAssertion {
    vta_sdk::sealed_transfer::ProducerAssertion {
        producer_did: node_did.to_string(),
        proof: vta_sdk::sealed_transfer::AssertionProof::PinnedOnly,
    }
}

/// The bytes of a key type's private half as the export door renders it, at
/// most: the 32-byte seed or scalar of every type but ML-KEM-1024, whose
/// expanded decapsulation key is 3,168 bytes. A type this build adds later is
/// bounded generously.
fn private_key_len(key_type: &vta_sdk::keys::KeyType) -> usize {
    use vta_sdk::keys::KeyType;
    match key_type {
        KeyType::MlKem1024 => 3_168,
        KeyType::Ed25519
        | KeyType::X25519
        | KeyType::P256
        | KeyType::MlDsa44
        | KeyType::MlDsa65
        | KeyType::MlDsa87
        | KeyType::MlKem768X25519 => 32,
        _ => 8_192,
    }
}

/// Conformance item 7, before any key is loaded: the widest the sealed bundle
/// and the signed response can be for the planned keys. Every private key is
/// stood in for by the longest string its type can render to (all-`0xff`
/// bytes, which base58 encodes longest), and the seal's length is bounded by
/// [`vta_sdk::sealed_transfer::sealed_armor_len_bound_for`]. A release this
/// passes never exceeds either bound; one it refuses could, at most, have just
/// fitted.
fn fits<'a>(
    did: &str,
    bundle_version: u64,
    planned: impl Iterator<Item = (&'a str, &'a vta_sdk::keys::KeyType, bool)>,
    producer: &vta_sdk::sealed_transfer::ProducerAssertion,
) -> Result<(), String> {
    use vta_sdk::sealed_transfer::{
        ContextSecretsSealed, SealedPayloadV1, VERSION_V3, sealed_armor_len_bound_for,
    };
    let mut entries = Vec::new();
    for (kid, key_type, staged) in planned {
        let private = if *key_type == vta_sdk::keys::KeyType::MlKem768X25519 {
            multibase::encode(multibase::Base::Base64Url, [0xffu8; 32])
        } else {
            let mut bytes = key_type.multicodec_private().to_vec();
            bytes.extend(std::iter::repeat_n(0xffu8, private_key_len(key_type)));
            multibase::encode(multibase::Base::Base58Btc, bytes)
        };
        entries.push(serde_json::json!({
            "keyId": kid,
            "keyType": key_type,
            "privateKeyMultibase": private,
            "state": if staged { "staged" } else { "active" },
        }));
    }
    let stand_in: vta_sdk::sealed_transfer::ContextSecretsPayload =
        serde_json::from_value(serde_json::json!({
            "did": did,
            "bundleVersion": bundle_version.max(1),
            "secrets": entries,
        }))
        .map_err(|e| format!("the planned keys do not form a 2.0 bundle: {e}"))?;
    let armor = sealed_armor_len_bound_for(
        VERSION_V3,
        &SealedPayloadV1::ContextSecrets(Box::new(ContextSecretsSealed(stand_in))),
        producer,
    )
    .map_err(|e| format!("the sealed bundle's length could not be bounded: {e}"))?;
    if armor > MAX_SEALED_SECRETS {
        return Err(format!(
            "responseTooLarge: the sealed bundle could reach {armor} characters, over \
             sealedSecrets' {MAX_SEALED_SECRETS}"
        ));
    }
    // The payload's other members: the DID (JSON-escaped at its widest), a
    // 20-digit version, the 64-character digest, and the member names.
    let document = armor + did.len() * 6 + 20 + 64 + 128 + ENVELOPE_AND_PROOF_RESERVE;
    if document > MAX_RESPONSE_DOCUMENT {
        return Err(format!(
            "responseTooLarge: the signed response could reach {document} bytes, over \
             maxDocumentBytes' {MAX_RESPONSE_DOCUMENT}"
        ));
    }
    Ok(())
}

/// Seal the cleartext v3 to the request's `sealingKey` alone (Conformance item
/// 9): no other key, no other version, whatever the producer's floor.
#[cfg(feature = "webvh")]
async fn seal(
    state: &AppState,
    key: &vta_sdk::sealed_transfer::MlKem1024PublicKey,
    producer: vta_sdk::sealed_transfer::ProducerAssertion,
    payload: &vta_sdk::sealed_transfer::ContextSecretsSealed,
) -> Result<String, vta_sdk::sealed_transfer::SealedTransferError> {
    use vta_sdk::sealed_transfer::{Recipient, SealedPayloadV1, armor, seal_payload_to};
    let mut bundle_id = [0u8; 16];
    rand::fill(&mut bundle_id);
    let nonce_store =
        crate::sealed_nonce_store::PersistentNonceStore::new(state.sealed_nonces_ks.clone());
    let recipient = Recipient::MlKem1024(key.clone());
    let bundle = seal_payload_to(
        &recipient,
        bundle_id,
        producer,
        &SealedPayloadV1::ContextSecrets(Box::new(payload.clone())),
        &nonce_store,
    )
    .await?;
    Ok(armor::encode(&bundle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::keys::KeyType;

    const DID: &str = "did:webvh:QmExample:example.com:rooms:host-1";

    fn kids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{DID}#key-{i}")).collect()
    }

    /// Conformance item 7: a DID's two classical keys fit; forty ML-KEM-1024
    /// decapsulation keys (3,168 bytes each) cannot fit `sealedSecrets`, and
    /// the refusal is the declared `responseTooLarge`.
    #[test]
    fn a_bundle_too_large_for_one_response_is_response_too_large() {
        let producer = producer_assertion("did:webvh:QmNode:node.example");
        let small = kids(2);
        assert!(
            fits(
                DID,
                1,
                small.iter().map(|k| (k.as_str(), &KeyType::Ed25519, false)),
                &producer,
            )
            .is_ok()
        );
        let large = kids(40);
        let why = fits(
            DID,
            1,
            large
                .iter()
                .map(|k| (k.as_str(), &KeyType::MlKem1024, false)),
            &producer,
        )
        .unwrap_err();
        assert!(why.starts_with("responseTooLarge"), "{why}");

        let doc: TrustTask<Value> = serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:5c1e4a52-8b1f-4d7c-9a51-0b0c2d3e4f50",
            "type": "https://trusttasks.org/spec/vta/contexts/secrets/2.0",
            "issuedAt": "2026-12-23T00:00:00Z",
            "issuer": "did:key:z6MkCaller",
            "recipient": "did:web:vta.example",
            "payload": { "id": "rooms/host-1", "sealingKey": "z" },
        }))
        .unwrap();
        let out = reject_too_large(&doc);
        let body: Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(
            body.pointer("/payload/code").and_then(Value::as_str),
            Some("vta/contexts/secrets:responseTooLarge"),
            "{body}"
        );
    }
}
