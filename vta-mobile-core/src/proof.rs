//! Shared Data Integrity proof construction **and verification** for
//! DID-signed Trust Tasks.
//!
//! Construction: the holder key never enters Rust — `affinidi-data-integrity`'s
//! `prepare_sign_input` does the `eddsa-jcs-2022` canonicalization, the native
//! [`Signer`] signs the result, and we assemble the proof. Used by the step-up
//! DID-signed gate ([`crate::stepup`]) and VTA `authenticate` ([`crate::session`]).
//!
//! Every document the device sends is signed: the VTA and the VTC accept a
//! Trust Task over DIDComm or TSP only when its proof verifies as its `issuer`
//! and that issuer is the transport sender, so the proof is what authenticates
//! the request. Requests are signed under [`REQUEST_PROOF_PURPOSE`]
//! (`authentication`, [`attach_did_signed_proof`]). The exception is the human
//! approver's own decision (the step-up `approve-response` and the
//! `task-consent/decision`), where the proof is the approver's evidence and is
//! signed under [`APPROVAL_PROOF_PURPOSE`] (`assertionMethod`,
//! [`attach_approval_proof`]), with a key the approver's DID document lists
//! under `assertionMethod`. Both refuse to sign a document that does not
//! name the signer as its `issuer`, or that lacks a `recipient` or an
//! `issuedAt`, because the peer would refuse it anyway.
//!
//! Verification, of two kinds:
//!
//! - [`verify_signed_request`] is the gate every inbound approval request passes
//!   before its content may be shown to the operator (the task-consent request
//!   in [`crate::consent`], the step-up approve-request in [`crate::task`]). Any
//!   failure is [`FfiError::UntrustedIssuer`] — the typed "do not prompt"
//!   refusal.
//! - [`verify_reply`] is the gate every reply to a document the device sent
//!   passes before anything reads it. Any failure is
//!   [`FfiError::UnverifiedReply`].

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use multibase::Base;
use serde::Serialize;
use trust_tasks_rs::{Proof, TrustTask};
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_issuer};

use crate::error::FfiError;
use crate::keys::Signer;

/// The proof purpose of every document this device signs. A Trust Task request
/// is the device authenticating itself to its peer (VTI-KEY-106), and the peer
/// requires the proof to verify as the transport sender.
pub(crate) const REQUEST_PROOF_PURPOSE: &str = "authentication";

/// The proof purpose a peer's reply must be signed under (VTI-KEY-106: the VTA
/// and the VTC sign every response, errors included, with their operational
/// key under `authentication`).
pub(crate) const REPLY_PROOF_PURPOSE: &str = "authentication";

/// The proof purpose the VTA signs the approval requests it pushes to a device
/// under (step-up approve-request, consent and task-consent request). These are
/// the VTA's operational messages, signed with its operational key under
/// `authentication` (VTI-KEY-106), and the key must be listed there.
pub(crate) const PUSHED_REQUEST_PROOF_PURPOSE: &str = "authentication";

/// The proof purpose of the human approver's own decisions: the step-up
/// `approve-response` and the `task-consent/decision`. Their proof is not only
/// the device authenticating the message: it is the approver's evidence that
/// the executor records, an assertion by the approver, so it is
/// `assertionMethod`. The did-hosting RP (affinidi-webvh-service #213,
/// `verify_approval`) refuses a decision under any other purpose, or by a key
/// not listed under `assertionMethod`.
pub(crate) const APPROVAL_PROOF_PURPOSE: &str = "assertionMethod";

/// Build an `eddsa-jcs-2022` Data Integrity proof over `doc` (which MUST NOT yet
/// carry a proof), signed via the native `signer` under
/// [`REQUEST_PROOF_PURPOSE`], and attach it. `created` is an RFC 3339
/// timestamp.
///
/// Refuses, before anything is signed, a document that
///
/// - already carries a proof,
/// - has an empty `id`,
/// - does not name the signer as its `issuer` (the peer binds the proof's
///   signer, the `issuer` and the transport sender to one DID, so a document
///   issued in someone else's name is refused there — and signing it here
///   would be the device vouching for a claim it cannot make),
/// - has no `recipient` (the proof must bind the document to one peer, or it
///   could be replayed to another), or
/// - has no `issuedAt`.
pub(crate) fn attach_did_signed_proof<P: Serialize>(
    doc: &mut TrustTask<P>,
    signer: &dyn Signer,
    created: &str,
) -> Result<(), FfiError> {
    attach_proof(doc, signer, created, REQUEST_PROOF_PURPOSE)
}

/// [`attach_did_signed_proof`] under [`APPROVAL_PROOF_PURPOSE`], for the human
/// approver's own decision (step-up `approve-response`, `task-consent/decision`).
/// The same refusals apply, and one more: the approver's DID document must list
/// the signing key under `assertionMethod`. A consumer that checks the
/// relationship would refuse the decision otherwise, after the human approved.
pub(crate) fn attach_approval_proof<P: Serialize>(
    doc: &mut TrustTask<P>,
    signer: &dyn Signer,
    created: &str,
) -> Result<(), FfiError> {
    let signer_did = signer.did();
    let vm = did_key_vm(&signer_did)?;
    let did_doc = local_did_document(&signer_did)?;
    require_listed_under(&did_doc, &vm, APPROVAL_PROOF_PURPOSE)?;
    attach_proof(doc, signer, created, APPROVAL_PROOF_PURPOSE)
}

/// The DID document of a locally resolvable DID (the device's `did:key`),
/// without network I/O.
fn local_did_document(did: &str) -> Result<serde_json::Value, FfiError> {
    let invalid = |reason: String| FfiError::InvalidInput { reason };
    let parsed: affinidi_did_common::DID = did
        .parse()
        .map_err(|e| invalid(format!("`{did}` is not a DID: {e}")))?;
    let doc = parsed
        .resolve()
        .map_err(|e| invalid(format!("could not resolve `{did}` locally: {e}")))?;
    serde_json::to_value(&doc)
        .map_err(|e| invalid(format!("could not read the DID document of `{did}`: {e}")))
}

/// Refuse, before signing, unless `did_doc` lists `vm` under `relationship`.
fn require_listed_under(
    did_doc: &serde_json::Value,
    vm: &str,
    relationship: &str,
) -> Result<(), FfiError> {
    if lists_method_under(did_doc, vm, relationship) {
        Ok(())
    } else {
        Err(FfiError::InvalidInput {
            reason: format!(
                "{vm} is not listed under `{relationship}` in its DID document; \
                 a decision signed with it would be refused"
            ),
        })
    }
}

fn attach_proof<P: Serialize>(
    doc: &mut TrustTask<P>,
    signer: &dyn Signer,
    created: &str,
    purpose: &str,
) -> Result<(), FfiError> {
    let refuse = |reason: String| Err(FfiError::InvalidInput { reason });
    let signer_did = signer.did();
    if doc.proof.is_some() {
        return refuse("the document already carries a proof".into());
    }
    if doc.id.is_empty() {
        return refuse("a signed document needs a unique `id`".into());
    }
    match doc.issuer.as_deref() {
        Some(issuer) if issuer == signer_did => {}
        Some(issuer) => {
            return refuse(format!(
                "the document names `{issuer}` as its issuer but would be signed by `{signer_did}`"
            ));
        }
        None => return refuse("a signed document must name its issuer".into()),
    }
    if doc.recipient.as_deref().is_none_or(str::is_empty) {
        return refuse("a signed document must name its recipient".into());
    }
    if doc.issued_at.is_none() {
        return refuse("a signed document must carry `issuedAt`".into());
    }
    let created = canonical_created(created)?;

    // `DataIntegrityProof` is `#[non_exhaustive]` as of affinidi-data-integrity
    // 0.7.6 — build via `new` (the in-process `sign` would require the holder
    // key in Rust, which this flow deliberately avoids). `proof_value` is filled
    // in below after the native signer produces the signature.
    let mut proof_config = DataIntegrityProof::new(
        CryptoSuite::EddsaJcs2022,
        did_key_vm(&signer_did)?,
        purpose.to_string(),
        None,
        Some(created),
        None,
    );

    // Library does eddsa-jcs-2022 canonicalization + hashing of (document, proof
    // config); the native enclave signs the result.
    let signing_input = prepare_sign_input(&*doc, &proof_config, CryptoSuite::EddsaJcs2022)
        .map_err(|e| FfiError::InvalidInput {
            reason: format!("failed to canonicalize for signing: {e}"),
        })?;
    let signature = signer.sign(signing_input)?;
    proof_config.proof_value = Some(multibase::encode(Base::Base58Btc, signature));

    let proof_json = serde_json::to_value(&proof_config).map_err(|e| FfiError::InvalidInput {
        reason: format!("proof serialize: {e}"),
    })?;
    doc.proof = Some(
        serde_json::from_value::<Proof>(proof_json)
            .map_err(|e| FfiError::InvalidInput {
                reason: format!("proof shape: {e}"),
            })?
            .into(),
    );
    Ok(())
}

/// `created` in the one spelling the emitted document will carry.
///
/// A peer verifies the JSON as received, so the `created` that is signed must
/// be the `created` that is sent, and should agree with `issuedAt` when the
/// caller passes the same instant. `issuedAt` is written through
/// `vta_sdk::tt_time::to_timestamp` (`Z`, 0/3/6/9 fractional digits — the
/// form chrono's serde wrote for a `DateTime<Utc>`); `created` is rendered
/// through the same function, so a caller's `+00:00`, nanoseconds, `.000Z` or
/// offset is signed and sent in one spelling.
fn canonical_created(created: &str) -> Result<String, FfiError> {
    let invalid = |reason: String| FfiError::InvalidInput { reason };
    let instant = affinidi_time::parse_rfc3339(created)
        .map_err(|e| invalid(format!("`{created}` is not an RFC 3339 timestamp: {e}")))?;
    vta_sdk::tt_time::to_timestamp(instant)
        .map(affinidi_time::Rfc3339Timestamp::into_string)
        .map_err(|e| invalid(format!("`{created}` has no wire rendering: {e}")))
}

/// Verify the Data Integrity proof, or proof set, on an inbound approval
/// request and return the **proven** issuer DID.
///
/// This is the consumer side of the spec's `untrusted_issuer` rule (task-consent
/// request 0.1, consumer rule 1): *"Verify the `proof` and that the `issuer` is
/// an executor it is enrolled with. An unverifiable request → `untrusted_issuer`;
/// the device MUST NOT prompt."* Every failure maps to
/// [`FfiError::UntrustedIssuer`] so the native layer has exactly one variant
/// meaning "drop this, never prompt".
///
/// Enforced, in order:
/// 1. the document carries an `issuer` and a `proof`;
/// 2. `proof` is one Data Integrity proof or a non-empty proof set, every
///    member of which has `proofPurpose:authentication` (the VTA signs these
///    operational messages with its operational key, VTI-KEY-106) and a suite
///    in [`PEER_CRYPTOSUITES`]. A VTA whose DID lists an ML-DSA
///    `authentication` key may sign with that key as well, so `proof` is an
///    array;
/// 3. the DID of every member's `verificationMethod` **is** the document
///    `issuer` (a valid signature only proves *some* key signed; authenticity
///    additionally requires that key to be the declared issuer's);
/// 4. the issuer is in `trusted_issuers` — the enrolled-executor allowlist the
///    native layer holds (the enrolled VTA DID plus any granted executor DIDs).
///    Checked **before** any DID resolution so the device never performs
///    network I/O on behalf of a DID it is not enrolled with;
/// 5. every member's verification method is listed under `authentication` in
///    the issuer's DID document, and its signature verifies against key
///    material resolved from it, via the crate's shared resolver cache
///    (`did:key` offline; `did:web` / `did:webvh` over the network). One member
///    that does not refuses the request.
///
/// Verification runs over the **raw** JSON document (`proof` removed), not a
/// typed round-trip — so it is byte-faithful to what the executor signed, extra
/// wire fields included.
pub(crate) async fn verify_signed_request(
    raw: &serde_json::Value,
    trusted_issuers: &[String],
) -> Result<String, FfiError> {
    let refuse = |reason: String| FfiError::UntrustedIssuer { reason };

    let issuer = raw
        .get("issuer")
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse("request carries no issuer to bind the proof to".into()))?;

    let proof_value = raw
        .get("proof")
        .ok_or_else(|| refuse("request carries no proof".into()))?;
    let members = proof_members(proof_value)
        .map_err(|reason| refuse(format!("the request's proof {reason}")))?;
    for (i, member) in members.iter().enumerate() {
        check_proof_member(member, issuer, PUSHED_REQUEST_PROOF_PURPOSE)
            .map_err(|reason| refuse(format!("the request's proof {i}: {reason}")))?;
    }

    if !trusted_issuers.iter().any(|t| t == issuer) {
        return Err(refuse(format!(
            "issuer {issuer} is not an executor this device is enrolled with"
        )));
    }

    verify_raw(raw, issuer).await.map_err(refuse)?;

    Ok(issuer.to_string())
}

/// Verify the reply to a Trust Task this device sent, before anything reads it.
///
/// `request` is the document as sent; `expected_signer` is the peer it was sent
/// to (the VTA DID). The reply is accepted only when all of these hold:
///
/// 1. its `type` is the request's `type` plus `#response`, or a
///    `trust-task-error` — an answer to a different question is not an answer;
/// 2. its `threadId` is the request's thread (`request.threadId ?? request.id`,
///    SPEC §4.9). The request's `id` is fresh per request, so this binds the
///    reply to this request and a replayed reply to an earlier one is refused;
/// 3. its `issuer` is `expected_signer`, and its `recipient` is the request's
///    `issuer` (this device);
/// 4. it carries a Data Integrity proof, or a non-empty proof set, every
///    member of which is under `authentication` (VTI-KEY-106), names a
///    `verificationMethod` of `expected_signer`, and uses `eddsa-jcs-2022` or
///    `mldsa{44,65,87}-jcs-2024`. A VTA whose DID lists an ML-DSA
///    `authentication` key signs every reply with both its operational key and
///    that key, so `proof` is an array; a classical VTA sends one object;
/// 5. every member verifies, by a key `expected_signer` lists under
///    `authentication`, over the reply with its `proof` removed. One member
///    that does not refuses the reply.
///
/// **Error replies are held to the same rule.** The VTA and the VTC sign
/// refusals too (VTI-KEY-106), and an unattributable `trust-task-error` is no
/// more the peer's word than an unattributable success — acting on one lets
/// anyone on the path make the device believe its approval was refused.
///
/// Every failure is [`FfiError::UnverifiedReply`].
pub(crate) async fn verify_reply(
    request: &serde_json::Value,
    reply: &serde_json::Value,
    expected_signer: &str,
) -> Result<(), FfiError> {
    let refuse = |reason: String| FfiError::UnverifiedReply { reason };
    let str_field = |doc: &serde_json::Value, name: &str| {
        doc.get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };

    if expected_signer.is_empty() {
        return Err(refuse("no peer to verify the reply against".into()));
    }
    let request_id = str_field(request, "id")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| refuse("the request has no `id` to thread a reply to".into()))?;
    let request_type =
        str_field(request, "type").ok_or_else(|| refuse("the request has no `type`".into()))?;
    let our_did =
        str_field(request, "issuer").ok_or_else(|| refuse("the request names no issuer".into()))?;
    let expected_thread = str_field(request, "threadId").unwrap_or(request_id);

    // 1. It answers this question.
    let reply_type = str_field(reply, "type").unwrap_or_default();
    let is_error = reply_type.starts_with(TRUST_TASK_ERROR_TYPE_PREFIX);
    if !is_error && reply_type != format!("{request_type}#response") {
        return Err(refuse(format!(
            "the reply's type `{reply_type}` does not answer a `{request_type}` request"
        )));
    }

    // 2. It answers this request.
    match str_field(reply, "threadId") {
        Some(thread) if thread == expected_thread => {}
        Some(thread) => {
            return Err(refuse(format!(
                "the reply is threaded to `{thread}`, not to the request `{expected_thread}`"
            )));
        }
        None => return Err(refuse("the reply carries no `threadId`".into())),
    }

    // 3. It is from the peer, to us.
    match str_field(reply, "issuer") {
        Some(issuer) if issuer == expected_signer => {}
        Some(issuer) => {
            return Err(refuse(format!(
                "the reply is issued by `{issuer}`, not by `{expected_signer}`"
            )));
        }
        None => return Err(refuse("the reply names no issuer".into())),
    }
    match str_field(reply, "recipient") {
        Some(recipient) if recipient == our_did => {}
        Some(recipient) => {
            return Err(refuse(format!(
                "the reply is addressed to `{recipient}`, not to `{our_did}`"
            )));
        }
        None => return Err(refuse("the reply names no recipient".into())),
    }

    // 4 + 5. Its proof is the peer's, under `authentication`, and verifies.
    let proof_value = reply
        .get("proof")
        .ok_or_else(|| refuse("the reply carries no proof".into()))?;
    let members = proof_members(proof_value)
        .map_err(|reason| refuse(format!("the reply's proof {reason}")))?;
    for (i, member) in members.iter().enumerate() {
        check_proof_member(member, expected_signer, REPLY_PROOF_PURPOSE)
            .map_err(|reason| refuse(format!("the reply's proof {i}: {reason}")))?;
    }

    verify_raw(reply, expected_signer).await.map_err(refuse)
}

/// The cryptosuites a peer's proof members may use, on a reply and on a pushed
/// request: `eddsa-jcs-2022` by the peer's operational key, and
/// `mldsa{44,65,87}-jcs-2024` by its ML-DSA `authentication` key when it signs
/// with both (a proof set). Any other suite refuses the document rather than
/// being set aside, so a member the device cannot judge never rides beside one
/// it can.
const PEER_CRYPTOSUITES: [&str; 4] = [
    "eddsa-jcs-2022",
    "mldsa44-jcs-2024",
    "mldsa65-jcs-2024",
    "mldsa87-jcs-2024",
];

/// The members of a document's `proof`: the one proof, or every proof of a
/// non-empty proof set.
fn proof_members(proof: &serde_json::Value) -> Result<&[serde_json::Value], &'static str> {
    match proof {
        serde_json::Value::Array(set) if set.is_empty() => {
            Err("is an empty proof set, so the document is unsigned")
        }
        serde_json::Value::Array(set) => Ok(set),
        serde_json::Value::Object(_) => Ok(std::slice::from_ref(proof)),
        _ => Err("is neither a proof nor a proof set"),
    }
}

/// What every member of a peer's proof must say before any of it is verified:
/// it is a proof under `purpose`, by a key of `signer`, in one of
/// [`PEER_CRYPTOSUITES`]. The cryptography, all members or none, is
/// [`verify_raw`]'s, which binds each key to the purpose its proof declares
/// (VTI-KEY-022).
fn check_proof_member(
    member: &serde_json::Value,
    signer: &str,
    purpose: &str,
) -> Result<(), String> {
    let field = |name: &str| member.get(name).and_then(serde_json::Value::as_str);
    if !member.is_object() {
        return Err("is not a proof object".into());
    }
    match field("proofPurpose") {
        Some(declared) if declared == purpose => {}
        Some(declared) => {
            return Err(format!(
                "its proof purpose is `{declared}`, not `{purpose}`"
            ));
        }
        None => return Err("it declares no proof purpose".into()),
    }
    let vm_did = field("verificationMethod")
        .and_then(|vm| vm.split('#').next())
        .unwrap_or_default();
    if vm_did.is_empty() || vm_did != signer {
        return Err(format!("it is signed by `{vm_did}`, not by `{signer}`"));
    }
    match field("cryptosuite") {
        Some(suite) if PEER_CRYPTOSUITES.contains(&suite) => Ok(()),
        Some(suite) => Err(format!(
            "its cryptosuite `{suite}` is not one a peer may use ({})",
            PEER_CRYPTOSUITES.join(", ")
        )),
        None => Err("it names no cryptosuite".into()),
    }
}

/// The `type` prefix of a framework error document.
const TRUST_TASK_ERROR_TYPE_PREFIX: &str = "https://trusttasks.org/spec/trust-task-error/";

/// Verify every proof on `raw` as `signer`'s, through vta-sdk's shared
/// verifier, over `raw` as received.
///
/// `verify_trust_task_issuer` reads a single proof or a proof set and
/// verifies a set all or nothing: every member must verify, under one purpose,
/// by one signer (framework SPEC §4.7.4), each by a key the signer lists under
/// the purpose it declares (VTI-KEY-022), and a signer whose document declares
/// the `pq` posture must carry a proof under every algorithm it publishes for
/// that purpose. It re-resolves a cached DID document once before failing, so a
/// signer that rotated a key in place is not refused on stale material
/// (VTI-KEY-134).
async fn verify_raw(raw: &serde_json::Value, signer: &str) -> Result<(), String> {
    // A shape check only: the proof is verified over `raw` as received, never over a
    // re-serialisation of the typed document (VTI-45).
    let _doc: TrustTask<serde_json::Value> = serde_json::from_value(raw.clone())
        .map_err(|e| format!("not a Trust Task document: {e}"))?;
    let client = crate::resolver::client().await.map_err(|e| e.to_string())?;
    let resolver = TrustTaskVmResolver::new(client.clone());
    let proven = verify_trust_task_issuer(raw, &resolver)
        .await
        .map_err(|e| format!("proof verification failed: {e}"))?;
    if proven != signer {
        return Err(format!("the proof is by `{proven}`, not by `{signer}`"));
    }
    Ok(())
}

/// Whether `did_doc` lists the verification method `vm` under `relationship`,
/// by absolute DID URL, by relative `#fragment`, or as an embedded method.
pub(crate) fn lists_method_under(
    did_doc: &serde_json::Value,
    vm: &str,
    relationship: &str,
) -> bool {
    let fragment = vm.find('#').map(|i| &vm[i..]);
    let names_vm = |id: &str| id == vm || fragment.is_some_and(|f| id == f);
    did_doc
        .get(relationship)
        .and_then(serde_json::Value::as_array)
        .is_some_and(|entries| {
            entries.iter().any(|entry| match entry {
                serde_json::Value::String(id) => names_vm(id),
                serde_json::Value::Object(m) => m
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(names_vm),
                _ => false,
            })
        })
}

/// Derive the verification-method URI for a `did:key` holder. The mobile holder
/// key is a `did:key`, whose verification method is `<did>#<method-specific-id>`.
pub(crate) fn did_key_vm(did: &str) -> Result<String, FfiError> {
    let suffix = did
        .strip_prefix("did:key:")
        .ok_or_else(|| FfiError::InvalidInput {
            reason: format!("the DID-signed gate requires a did:key holder; got {did}"),
        })?;
    Ok(format!("{did}#{suffix}"))
}

/// Deterministic executor keys + the production sign path, for the request
/// verification tests in [`crate::consent`] and [`crate::task`]. Mirrors the
/// VTA's `mint_signed_requests` (`vta-service` `consent_request.rs`): sign the
/// proofless document with `eddsa-jcs-2022` / `authentication`, attach the
/// proof. `did:key` issuers resolve offline, so the tests exercise the full
/// verify path without touching the network.
#[cfg(test)]
pub(crate) mod test_support {
    use affinidi_data_integrity::crypto_suites::CryptoSuite;
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    use ed25519_dalek::SigningKey;

    /// The `did:key` of the deterministic Ed25519 key seeded from `seed`.
    pub(crate) fn did_for(seed: u8) -> String {
        affinidi_crypto::did_key::ed25519_pub_to_did_key(
            &SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
        )
    }

    fn secret_for(seed: u8) -> affinidi_secrets_resolver::secrets::Secret {
        let did = did_for(seed);
        let vm = format!("{did}#{}", did.strip_prefix("did:key:").unwrap());
        affinidi_secrets_resolver::secrets::Secret::generate_ed25519(Some(&vm), Some(&[seed; 32]))
    }

    /// A hybrid VTA: its DID, and its Ed25519 and ML-DSA-65 keys, both listed
    /// under `authentication`. The DID is a `did:peer`, which resolves offline.
    pub(crate) fn hybrid_vta() -> (
        String,
        affinidi_secrets_resolver::secrets::Secret,
        affinidi_secrets_resolver::secrets::Secret,
    ) {
        use vta_sdk::keys::KeyType;

        let vta = vta_sdk::did_peer::mint_pq_client_peer(None).expect("mint a hybrid DID");
        let entry = |kind: KeyType| vta.secrets.iter().find(|e| e.key_type == kind).unwrap();
        let classical = vta_sdk::did_key::secret_from_entry(entry(KeyType::Ed25519))
            .expect("load the Ed25519 key");
        // The bundle keeps the ML-DSA-65 key as its 32-byte seed.
        let pq_entry = entry(KeyType::MlDsa65);
        let (_, pq_seed) = multibase::decode(&pq_entry.private_key_multibase).unwrap();
        let pq_seed: [u8; 32] = pq_seed.try_into().expect("a 32-byte seed");
        let pq = affinidi_secrets_resolver::secrets::Secret::generate_ml_dsa_65(
            Some(&pq_entry.key_id),
            Some(&pq_seed),
        );
        (vta.did.clone(), classical, pq)
    }

    /// Sign `doc` (which must not yet carry a proof) as the `seed` executor and
    /// attach the proof, exactly as the VTA signs an outbound request.
    pub(crate) async fn sign_as(doc: &mut serde_json::Value, seed: u8) {
        sign_as_with_purpose(doc, seed, super::PUSHED_REQUEST_PROOF_PURPOSE).await;
    }

    /// [`sign_as`] under an explicit proof purpose — the VTA signs its replies
    /// under `authentication`.
    pub(crate) async fn sign_as_with_purpose(doc: &mut serde_json::Value, seed: u8, purpose: &str) {
        let proof = DataIntegrityProof::sign(
            &*doc,
            &secret_for(seed),
            SignOptions::new()
                .with_proof_purpose(purpose)
                .with_cryptosuite(CryptoSuite::EddsaJcs2022),
        )
        .await
        .expect("test signing cannot fail");
        doc["proof"] = serde_json::to_value(&proof).expect("proof serializes");
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{canonical_created, lists_method_under, local_did_document, require_listed_under};

    /// `created` is signed and sent in the form chrono's serde wrote for a
    /// `DateTime<Utc>`: `Z`, 0/3/6/9 fractional digits.
    #[test]
    fn created_takes_the_form_chrono_wrote() {
        for (given, sent) in [
            ("2026-05-30T10:00:00Z", "2026-05-30T10:00:00Z"),
            ("2026-05-30T10:00:00+00:00", "2026-05-30T10:00:00Z"),
            ("2026-05-30T10:00:00.000Z", "2026-05-30T10:00:00Z"),
            ("2026-05-30T12:00:00.5+02:00", "2026-05-30T10:00:00.500Z"),
            (
                "2026-05-30T10:00:00.123456789Z",
                "2026-05-30T10:00:00.123456789Z",
            ),
            ("2026-05-30T10:00:00.1234Z", "2026-05-30T10:00:00.123400Z"),
        ] {
            assert_eq!(canonical_created(given).unwrap(), sent, "{given}");
        }
        assert!(canonical_created("yesterday").is_err());
    }

    /// An approval is signed only with a key the approver lists under
    /// `assertionMethod`; the device's `did:key` does.
    #[test]
    fn an_approval_key_must_be_listed_under_assertion_method() {
        let doc = json!({
            "id": "did:web:approver.example",
            "authentication": ["#k1"],
        });
        let err = require_listed_under(&doc, "did:web:approver.example#k1", "assertionMethod")
            .unwrap_err();
        assert!(err.to_string().contains("assertionMethod"), "{err}");

        let did = super::test_support::did_for(9);
        let vm = super::did_key_vm(&did).unwrap();
        let doc = local_did_document(&did).unwrap();
        require_listed_under(&doc, &vm, "assertionMethod").unwrap();
    }

    /// A key the DID lists only under `assertionMethod` is not an
    /// `authentication` key, however the reference is spelled.
    #[test]
    fn a_method_counts_only_under_the_relationship_that_lists_it() {
        let doc = json!({
            "id": "did:web:vta.example",
            "authentication": ["did:web:vta.example#auth", { "id": "#embedded" }],
            "assertionMethod": ["#assert"]
        });
        assert!(lists_method_under(
            &doc,
            "did:web:vta.example#auth",
            "authentication"
        ));
        assert!(lists_method_under(
            &doc,
            "did:web:vta.example#embedded",
            "authentication"
        ));
        assert!(!lists_method_under(
            &doc,
            "did:web:vta.example#assert",
            "authentication"
        ));
        assert!(lists_method_under(
            &doc,
            "did:web:vta.example#assert",
            "assertionMethod"
        ));
        assert!(!lists_method_under(
            &doc,
            "did:web:vta.example#auth",
            "assertionMethod"
        ));
        assert!(!lists_method_under(
            &doc,
            "did:web:vta.example#other",
            "authentication"
        ));
    }

    /// A pushed request is refused when its key is one the issuer lists only
    /// under `assertionMethod`, even though the proof says `authentication`:
    /// the key must be authorised for the purpose the proof declares.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pushed_request_by_a_key_not_listed_under_authentication_is_refused() {
        use affinidi_data_integrity::crypto_suites::CryptoSuite;
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
        use affinidi_secrets_resolver::secrets::Secret;

        async fn pushed_by(purpose_code: char) -> (String, serde_json::Value) {
            let probe = Secret::generate_ed25519(None, Some(&[21; 32]));
            let mb = probe.get_public_keymultibase().expect("public key");
            let issuer = format!("did:peer:2.{purpose_code}{mb}");
            let secret =
                Secret::generate_ed25519(Some(&format!("{issuer}#key-1")), Some(&[21; 32]));
            let mut doc = json!({
                "id": "urn:uuid:pushed-1",
                "type": "https://trusttasks.org/spec/task-consent/request/0.1",
                "issuer": issuer,
                "recipient": "did:key:z6MkApprover",
                "issuedAt": "2026-09-25T10:00:00Z",
                "payload": {},
            });
            let proof = DataIntegrityProof::sign(
                &doc,
                &secret,
                SignOptions::new()
                    .with_proof_purpose("authentication")
                    .with_cryptosuite(CryptoSuite::EddsaJcs2022),
            )
            .await
            .expect("sign");
            doc["proof"] = serde_json::to_value(&proof).unwrap();
            (issuer, doc)
        }

        // `V`: the key is listed under `authentication` (and `assertionMethod`).
        let (issuer, doc) = pushed_by('V').await;
        super::verify_signed_request(&doc, std::slice::from_ref(&issuer))
            .await
            .expect("an authentication key verifies");

        // `A`: the same key, listed under `assertionMethod` only.
        let (issuer, doc) = pushed_by('A').await;
        let err = super::verify_signed_request(&doc, std::slice::from_ref(&issuer))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, crate::FfiError::UntrustedIssuer { .. }),
            "{err:?}"
        );
    }

    /// A pushed request's `proof` may be a proof set, as a reply's may: a VTA
    /// with an ML-DSA `authentication` key may sign with both keys. The set is
    /// accepted only whole, from the enrolled issuer, under `authentication`,
    /// in the suites a peer may use.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pushed_request_signed_with_a_proof_set_is_verified_whole() {
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};

        let (vta_did, classical, pq) = super::test_support::hybrid_vta();
        let request = |id: &str| {
            json!({
                "id": id,
                "type": "https://trusttasks.org/spec/task-consent/request/0.1",
                "issuer": vta_did,
                "recipient": "did:key:z6MkApprover",
                "issuedAt": "2026-12-31T10:00:00Z",
                "payload": {},
            })
        };
        let set_over = |doc: serde_json::Value, purpose: &'static str| {
            let (classical, pq) = (&classical, &pq);
            async move {
                let set = DataIntegrityProof::sign_multi(
                    &doc,
                    &[classical, pq],
                    SignOptions::new()
                        .with_proof_purpose(purpose)
                        .with_created(std::time::SystemTime::now()),
                )
                .await
                .expect("sign the set");
                serde_json::to_value(&set).unwrap()
            }
        };
        let doc = request("urn:uuid:pushed-set-1");
        let set = set_over(doc.clone(), super::PUSHED_REQUEST_PROOF_PURPOSE).await;
        assert_eq!(set.as_array().map(Vec::len), Some(2));
        let with = |proof: serde_json::Value| {
            let mut doc = doc.clone();
            doc["proof"] = proof;
            doc
        };
        let enrolled = [vta_did.clone()];

        let proven = super::verify_signed_request(&with(set.clone()), &enrolled)
            .await
            .expect("a request signed with a proof set verifies");
        assert_eq!(proven, vta_did);

        // The same keys' proofs over another document: well formed, and wrong.
        let elsewhere = set_over(
            request("urn:uuid:pushed-set-2"),
            super::PUSHED_REQUEST_PROOF_PURPOSE,
        )
        .await;
        let assertion = set_over(doc.clone(), "assertionMethod").await;
        let mut bad = vec![
            ("an empty set", with(json!([])), "empty proof set"),
            ("no proof object", with(json!("z123")), "neither a proof"),
            ("an assertion", with(assertion.clone()), "proof purpose"),
        ];
        for i in 0..2 {
            let mut broken = set.clone();
            broken[i] = elsewhere[i].clone();
            bad.push(("a broken member", with(broken), "verification failed"));
            let mut unknown = set.clone();
            unknown[i]["cryptosuite"] = json!("made-up-2099");
            bad.push(("an unknown suite", with(unknown), "cryptosuite"));
            let mut purpose = set.clone();
            purpose[i] = assertion[i].clone();
            bad.push(("another purpose", with(purpose), "proof purpose"));
            let mut foreign = set.clone();
            foreign[i]["verificationMethod"] = json!("did:key:z6MkOther#z6MkOther");
            bad.push(("another signer", with(foreign), "it is signed by"));
        }
        for (what, doc, needle) in bad {
            match super::verify_signed_request(&doc, &enrolled).await {
                Err(crate::FfiError::UntrustedIssuer { reason }) => {
                    assert!(reason.contains(needle), "{what}: {reason}")
                }
                other => panic!("{what}: expected UntrustedIssuer, got {other:?}"),
            }
        }

        // Whole and valid, but from an issuer this device is not enrolled with.
        let err = super::verify_signed_request(&with(set), &[super::test_support::did_for(40)])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("enrolled with"), "{err}");
    }

    /// A reply's `proof` may be a proof set: a VTA whose DID lists an ML-DSA
    /// `authentication` key signs every reply with its operational Ed25519 key
    /// and that key (`eddsa-jcs-2022` plus `mldsa65-jcs-2024`), errors too. The
    /// set is accepted only whole, from the peer, under `authentication`, in
    /// the suites a reply may use.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reply_signed_with_a_proof_set_is_verified_whole() {
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};

        let (vta_did, classical, pq) = super::test_support::hybrid_vta();
        let holder = super::test_support::did_for(31);
        let other = super::test_support::did_for(32);

        let request = json!({
            "id": "urn:uuid:request-set-1",
            "type": "https://trusttasks.org/spec/auth/whoami/0.1",
            "issuer": holder,
            "recipient": vta_did,
            "issuedAt": "2026-12-25T10:00:00Z",
            "payload": {},
        });
        let reply = json!({
            "id": "urn:uuid:reply-set-1",
            "type": "https://trusttasks.org/spec/auth/whoami/0.1#response",
            "threadId": "urn:uuid:request-set-1",
            "issuer": vta_did,
            "recipient": holder,
            "issuedAt": "2026-12-25T10:00:01Z",
            "payload": { "session": { "id": "s-1" } },
        });
        let options = || {
            SignOptions::new()
                .with_proof_purpose(super::REPLY_PROOF_PURPOSE)
                .with_created(std::time::SystemTime::now())
        };
        let set = DataIntegrityProof::sign_multi(&reply, &[&classical, &pq], options())
            .await
            .expect("sign the set");
        assert_eq!(set.len(), 2);
        let set = serde_json::to_value(&set).unwrap();
        let with = |proof: serde_json::Value| {
            let mut doc = reply.clone();
            doc["proof"] = proof;
            doc
        };
        let verify = |doc: serde_json::Value| {
            let request = request.clone();
            let vta_did = vta_did.clone();
            async move { super::verify_reply(&request, &doc, &vta_did).await }
        };
        let refused = |r: Result<(), crate::FfiError>, needle: &str| match r {
            Err(crate::FfiError::UnverifiedReply { reason }) => assert!(
                reason.contains(needle),
                "expected a refusal mentioning `{needle}`, got `{reason}`"
            ),
            other => panic!("expected UnverifiedReply mentioning `{needle}`, got {other:?}"),
        };

        // The two-proof set verifies.
        assert_eq!(set[0]["cryptosuite"], "eddsa-jcs-2022");
        assert_eq!(set[1]["cryptosuite"], "mldsa65-jcs-2024");
        verify(with(set.clone()))
            .await
            .expect("a reply signed with a proof set verifies");

        // So does the single classical proof a classical VTA sends.
        let single = DataIntegrityProof::sign(&reply, &classical, options())
            .await
            .expect("sign one");
        verify(with(serde_json::to_value(&single).unwrap()))
            .await
            .expect("a reply signed with one proof verifies");

        // An empty set is no proof.
        refused(verify(with(json!([]))).await, "empty proof set");

        // One member that does not verify refuses the set.
        let mut bad = set.clone();
        let value = bad[1]["proofValue"].as_str().unwrap().to_string();
        let last = value.chars().last().unwrap();
        bad[1]["proofValue"] = json!(format!(
            "{}{}",
            &value[..value.len() - 1],
            if last == '1' { '2' } else { '1' }
        ));
        refused(verify(with(bad)).await, "verification failed");

        // A member by another DID, valid for that DID, refuses the set.
        let mut foreign = reply.clone();
        foreign["issuer"] = json!(other);
        super::test_support::sign_as_with_purpose(&mut foreign, 32, super::REPLY_PROOF_PURPOSE)
            .await;
        let mut mixed = set.clone();
        mixed.as_array_mut().unwrap().push(foreign["proof"].clone());
        refused(verify(with(mixed)).await, "proof 2: it is signed by");

        // A member under a suite a reply may not use refuses the set, before
        // anything is verified.
        let mut disallowed = set.clone();
        disallowed[0]["cryptosuite"] = json!("ecdsa-jcs-2019");
        refused(verify(with(disallowed)).await, "proof 0: its cryptosuite");

        // A member under another purpose refuses the set.
        let mut purpose = set.clone();
        purpose[1]["proofPurpose"] = json!("assertionMethod");
        refused(verify(with(purpose)).await, "proof 1: its proof purpose");

        // A proof that is neither an object nor an array is no proof.
        refused(verify(with(json!("z123"))).await, "neither a proof");
    }
}
