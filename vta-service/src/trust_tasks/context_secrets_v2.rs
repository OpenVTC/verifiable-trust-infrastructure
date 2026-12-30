//! `vta/contexts/secrets/2.0`: a context DID's private keys, sealed with
//! sealed transfer v3 to the request's single-use ML-KEM-1024 `sealingKey`,
//! under the additive capability `context-secrets-release` (VTI-CTX-030 –
//! 037).
//!
//! The specification's recipient order (Conformance items 1 – 7), before
//! anything is returned:
//!
//! 1. The signer, then the key: a caller whose DID document lists ML-DSA
//!    authentication methods signed with one (else `permissionDenied`);
//!    `sealingKey` decodes to an ML-KEM-1024 encapsulation key that passes the
//!    FIPS 203 §7.2 check, and has not been presented with another document
//!    `id` (its SHA-256 is recorded against the first `id`, `sealing-key:` in
//!    the sealed-nonce keyspace). Else `sealingKeyInvalid`. Nothing about any
//!    context is read before this.
//! 2. – 6. [`decide_v2`]: under `key-export` for an entry it entitles, else
//!    under the capability — entitlement and the binding (`permissionDenied`,
//!    the caller's one answer), then `notFound`, `failedPrecondition`,
//!    `notReleasable`, then the capability's own conditions (the same
//!    `permissionDenied`).
//! 7. The response fits: an upper bound of the sealed bundle and of the signed
//!    response document, computed from the planned keys' types before any key
//!    is loaded, against `sealedSecrets`' 131072 characters and
//!    `maxDocumentBytes` (196608). Else `responseTooLarge`, with nothing loaded
//!    and nothing to discard; keys that cannot be measured are an internal
//!    error.
//!
//! Then [`deliver`] loads each key through the export door (recording the
//! holder of record first, under the capability); the cleartext moves into the
//! seal, v3 to `sealingKey` under `PinnedOnly`, and is zeroized when it drops;
//! [`commit`](crate::operations::context_secrets_release::commit) raises `bundleVersion` and writes the summary row; the spine
//! signs the response.
//!
//! The task is dispatched through the policy gate like every consequential
//! task, so an approval rule on its URI applies on top of the entry's
//! `stepUp`. Its response is never recorded (`Discloses::Secret`), and a
//! duplicate document is evaluated anew ([`super::reissued_on_redelivery`]):
//! entitlement again, the DID's current keys, sealed to the same key — never a
//! stored copy, so a key withdrawn since is never re-delivered (*Retries*).
//!
//! A `sealingKey`'s record names the bundles sealed to it, and is kept, with
//! their `sealed-nonce:` rows, until its document can no longer be accepted
//! (its `expiresAt` or the freshness window, plus the skew);
//! [`sweep_sealing_keys`] drops them on every storage-thread pass.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask};
use vti_specs::vta::contexts::secrets::v2_0 as t;

#[cfg(feature = "webvh")]
use super::helpers::success_response;
use super::helpers::{TrustTaskOutcome, reject_declared, reject_with};
use crate::auth::AuthClaims;
#[cfg(feature = "webvh")]
use crate::operations::context_secrets_release::deliver;
use crate::operations::context_secrets_release::{Refused, decide_v2};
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

    // 1. The signer, then the key, before anything about a context.
    if let Err(why) = super::external::require_post_quantum_signer(state, &doc, &auth.did).await {
        return reject_with(&doc, RejectReason::PermissionDenied { reason: why });
    }
    // That resolved the caller's DID, and its entry may have changed since.
    if let Err(e) = crate::auth::standing::recheck(auth).await {
        return super::helpers::app_error_to_reject(&doc, e);
    }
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
    let until = super::retain_until(&doc, std::time::SystemTime::now()).map_or_else(
        || crate::clock::now_secs() + vti_trust_task_server::FALLBACK_RETENTION_SECS as i64,
        crate::clock::unix_secs,
    );
    let claim = match claim_sealing_key(state, &key, &doc.id.to_string(), until).await {
        Ok(Some(claim)) => claim,
        Ok(None) => {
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
    };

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
    let note = plan.refusal_note();
    let producer = producer_assertion(&node_did);
    let planned = plan
        .keys()
        .iter()
        .map(|k| (k.kid(), &k.record().key_type, k.is_staged()));
    match fits(plan.did(), plan.bundle_version(), planned, &producer) {
        Ok(()) => {}
        Err(Unfit::TooLarge(why)) => {
            tracing::info!(context = %plan.context_id(), did = %plan.did(), "{why}");
            note.record(&deps, auth, "response-too-large").await;
            return reject_too_large(&doc);
        }
        Err(Unfit::Internal(why)) => {
            tracing::warn!(context = %plan.context_id(), did = %plan.did(), "{why}");
            note.record(&deps, auth, "size-unmeasurable").await;
            return reject_refused(&doc, Refused::Internal);
        }
    }

    #[cfg(feature = "webvh")]
    {
        let released = match deliver(&deps, auth, plan).await {
            Ok(r) => r,
            Err(refused) => return reject_refused(&doc, refused),
        };
        let crate::operations::context_secrets_release::Released {
            did,
            bundle_version,
            digest,
            payload,
            commit: finish,
        } = released;
        // The cleartext moves into the seal and is zeroized when it drops.
        let sealed = match seal(state, &key, &claim, producer, payload).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(%did, "sealing the released keys failed: {e}");
                note.record(&deps, auth, "seal-failed").await;
                return reject_with(
                    &doc,
                    RejectReason::InternalError {
                        reason: "the release could not be sealed".into(),
                    },
                );
            }
        };
        // `bundleVersion` is raised only now, after the size check and the
        // seal, and only if the DID's keys are still as decided.
        if let Err(refused) =
            crate::operations::context_secrets_release::commit(&deps, auth, &did, &digest, finish)
                .await
        {
            return reject_refused(&doc, refused);
        }
        let response: Result<t::Response, _> = serde_json::from_value(serde_json::json!({
            "did": did,
            "bundleVersion": bundle_version,
            "bundleDigest": digest,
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
        let _ = (key, claim, plan, producer);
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
        Refused::Unavailable => reject_with(doc, RejectReason::Unavailable { retry_after: None }),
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

/// The record of a `sealingKey`, `sealing-key:<SHA-256 of the key>` in the
/// sealed-nonce keyspace: the document `id` it was first presented with, the
/// end of that document's acceptance (its `expiresAt` or the freshness window,
/// plus the skew), and the bundle ids sealed to it, whose `sealed-nonce:` rows
/// go with it.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SealingKeyRecord {
    id: String,
    /// Unix seconds: kept until then, while the document can be accepted.
    until: i64,
    /// Lowercase hex of each bundle id sealed to the key.
    #[serde(default)]
    bundles: Vec<String>,
}

/// A claimed `sealingKey`: its row, as last read or written.
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
pub(super) struct SealingKeyClaim {
    row: String,
    raw: Vec<u8>,
}

fn sealing_key_row(key: &vta_sdk::sealed_transfer::MlKem1024PublicKey) -> String {
    format!("sealing-key:{}", hex::encode(key.digest()))
}

/// Record `key`'s SHA-256 against `doc_id`, the first document it was
/// presented with, kept until `until`: the claim for that document (a
/// duplicate of it included), `None` for any other (Conformance items 1 and
/// 9). A compare-and-set, so two documents racing with one key cannot both
/// pass. A row this build cannot read is never this document's.
async fn claim_sealing_key(
    state: &AppState,
    key: &vta_sdk::sealed_transfer::MlKem1024PublicKey,
    doc_id: &str,
    until: i64,
) -> Result<Option<SealingKeyClaim>, crate::error::AppError> {
    let row = sealing_key_row(key);
    let ks = &state.sealed_nonces_ks;
    let ours =
        |raw: &[u8]| serde_json::from_slice::<SealingKeyRecord>(raw).is_ok_and(|r| r.id == doc_id);
    if let Some(raw) = ks.get_raw(row.clone()).await? {
        return Ok(ours(&raw).then_some(SealingKeyClaim { row, raw }));
    }
    let raw = serde_json::to_vec(&SealingKeyRecord {
        id: doc_id.to_string(),
        until,
        bundles: Vec::new(),
    })?;
    let mut batch = vti_common::store::Batch::new();
    batch.require_absent(row.clone());
    batch.insert_raw(row.clone(), raw.clone());
    if ks.apply_batch(batch).await?.is_applied() {
        return Ok(Some(SealingKeyClaim { row, raw }));
    }
    Ok(match ks.get_raw(row.clone()).await? {
        Some(raw) if ours(&raw) => Some(SealingKeyClaim { row, raw }),
        _ => None,
    })
}

/// Add `bundle_id` to the claimed key's record **before** its `sealed-nonce:`
/// row is written, so no crash leaves a nonce row the sweep cannot find.
#[cfg(feature = "webvh")]
async fn record_bundle_id(
    state: &AppState,
    claim: &SealingKeyClaim,
    bundle_id: &[u8; 16],
) -> Result<(), crate::error::AppError> {
    let ks = &state.sealed_nonces_ks;
    let mut raw = claim.raw.clone();
    for _ in 0..8 {
        let mut record: SealingKeyRecord = serde_json::from_slice(&raw)?;
        record.bundles.push(hex::encode(bundle_id));
        let mut batch = vti_common::store::Batch::new();
        batch.require_unchanged(claim.row.clone(), raw.clone());
        batch.insert_raw(claim.row.clone(), serde_json::to_vec(&record)?);
        if ks.apply_batch(batch).await?.is_applied() {
            return Ok(());
        }
        // A duplicate sealed beside this one: read again and append.
        match ks.get_raw(claim.row.clone()).await? {
            Some(now) => raw = now,
            None => break,
        }
    }
    Err(crate::error::AppError::Internal(
        "the sealingKey record changed under its compare-and-set".into(),
    ))
}

/// Drop every `sealingKey` record whose document can no longer be accepted
/// (`until` passed), with the `sealed-nonce:` rows of the bundles sealed to
/// it; a record is kept for as long as its document could be accepted again,
/// so a key is never accepted with a second document while the first is still
/// acceptable (Conformance items 1 and 9). A record this build cannot read is
/// kept. Run on every storage-thread pass. Returns how many went.
pub(crate) async fn sweep_sealing_keys(
    ks: &vti_common::store::KeyspaceHandle,
    now: i64,
) -> Result<usize, crate::error::AppError> {
    let mut dropped = 0;
    for (key, raw) in ks.prefix_iter_raw("sealing-key:").await? {
        let Ok(record) = serde_json::from_slice::<SealingKeyRecord>(&raw) else {
            continue;
        };
        if record.until > now {
            continue;
        }
        let mut batch = vti_common::store::Batch::new();
        batch.require_unchanged(key.clone(), raw);
        batch.remove(key);
        for bundle in &record.bundles {
            batch.remove(format!("sealed-nonce:{bundle}"));
        }
        if ks.apply_batch(batch).await?.is_applied() {
            dropped += 1;
        }
    }
    Ok(dropped)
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

/// Why [`fits`] did not pass.
#[derive(Debug)]
enum Unfit {
    /// Over a bound: `responseTooLarge`.
    TooLarge(String),
    /// The planned keys could not be measured (they do not form a bundle the
    /// schema accepts, or the seal could not be bounded): an internal error,
    /// never `responseTooLarge`.
    Internal(String),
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
) -> Result<(), Unfit> {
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
        .map_err(|e| Unfit::Internal(format!("the planned keys do not form a 2.0 bundle: {e}")))?;
    let armor = sealed_armor_len_bound_for(
        VERSION_V3,
        &SealedPayloadV1::ContextSecrets(Box::new(ContextSecretsSealed::new(stand_in))),
        producer,
    )
    .map_err(|e| {
        Unfit::Internal(format!(
            "the sealed bundle's length could not be bounded: {e}"
        ))
    })?;
    if armor > MAX_SEALED_SECRETS {
        return Err(Unfit::TooLarge(format!(
            "responseTooLarge: the sealed bundle could reach {armor} characters, over \
             sealedSecrets' {MAX_SEALED_SECRETS}"
        )));
    }
    // The payload's other members: the DID (JSON-escaped at its widest), a
    // 20-digit version, the 64-character digest, and the member names.
    let document = armor + did.len() * 6 + 20 + 64 + 128 + ENVELOPE_AND_PROOF_RESERVE;
    if document > MAX_RESPONSE_DOCUMENT {
        return Err(Unfit::TooLarge(format!(
            "responseTooLarge: the signed response could reach {document} bytes, over \
             maxDocumentBytes' {MAX_RESPONSE_DOCUMENT}"
        )));
    }
    Ok(())
}

/// Seal the cleartext v3 to the request's `sealingKey` alone (Conformance item
/// 9): no other key, no other version, whatever the producer's floor. Takes
/// the cleartext by value: it moves into the sealed payload, never copied, and
/// is zeroized when that drops. The bundle id is recorded on the key's record
/// before its nonce row is written, so the sweep removes both.
#[cfg(feature = "webvh")]
async fn seal(
    state: &AppState,
    key: &vta_sdk::sealed_transfer::MlKem1024PublicKey,
    claim: &SealingKeyClaim,
    producer: vta_sdk::sealed_transfer::ProducerAssertion,
    payload: vta_sdk::sealed_transfer::ContextSecretsSealed,
) -> Result<String, String> {
    use vta_sdk::sealed_transfer::{Recipient, SealedPayloadV1, armor, seal_payload_to};
    let mut bundle_id = [0u8; 16];
    rand::fill(&mut bundle_id);
    record_bundle_id(state, claim, &bundle_id)
        .await
        .map_err(|e| e.to_string())?;
    let nonce_store =
        crate::sealed_nonce_store::PersistentNonceStore::new(state.sealed_nonces_ks.clone());
    let recipient = Recipient::MlKem1024(key.clone());
    let cleartext = SealedPayloadV1::ContextSecrets(Box::new(payload));
    let bundle = seal_payload_to(&recipient, bundle_id, producer, &cleartext, &nonce_store)
        .await
        .map_err(|e| e.to_string())?;
    drop(cleartext);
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
        let Err(Unfit::TooLarge(why)) = fits(
            DID,
            1,
            large
                .iter()
                .map(|k| (k.as_str(), &KeyType::MlKem1024, false)),
            &producer,
        ) else {
            panic!("forty ML-KEM-1024 keys fit")
        };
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
        // L2 of #3476's review: keys that do not form a bundle the schema
        // accepts are an internal error, never `responseTooLarge`.
        assert!(matches!(
            fits(
                "",
                1,
                small.iter().map(|k| (k.as_str(), &KeyType::Ed25519, false)),
                &producer
            ),
            Err(Unfit::Internal(_))
        ));

        let out = reject_too_large(&doc);
        let body: Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(
            body.pointer("/payload/code").and_then(Value::as_str),
            Some("vta/contexts/secrets:responseTooLarge"),
            "{body}"
        );
    }
}
