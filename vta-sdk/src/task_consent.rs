//! Answer a `task-consent/request/0.1` from a tool rather than a device.
//!
//! The ceremony has three documents (`docs/02-vta/task-consent.md`): a node
//! pushes a signed **request** to each approver, an approver returns a
//! DI-signed **decision**, and the requester is told once the grant exists.
//! Until this module existed only `vta-mobile-core` could produce a decision,
//! so an approver without an enrolled device could not answer at all — and at
//! the VTC, where every unrestricted-admin grant needs another admin's consent
//! (VTI-APV-014), that left a community with no CLI path to its own
//! administration.
//!
//! What lives here is what every approver surface has to get the same way:
//!
//! - [`match_code`] — the six characters the approver compares against the
//!   requester's screen. Derived from the **decoded** digest bytes, never from
//!   the multibase string, whose first characters are the same for every
//!   digest. Both ends of the comparison must call this.
//! - [`ConsentRequest::verify`] — the request's proof must verify, its signer
//!   must be its issuer, the issuer must be the node the approver expects, and
//!   it must be addressed to the approver. It returns a
//!   [`VerifiedConsentRequest`], the only type a decision can be built from,
//!   so an approval of an unverified request does not compile.
//! - [`VerifiedConsentRequest::decision`] — the decision payload, echoing the
//!   challenge and digest the node bound the request to.
//!
//! Signing and sending the decision stay with the caller's client, which
//! already holds the approver's key and a route to the node.

use serde_json::Value;

/// The generated `task-consent/decision/0.2` types.
pub use vti_specs::task_consent::decision::v0_2 as decision;
/// The generated `task-consent/request/0.1` types.
pub use vti_specs::task_consent::request::v0_1 as request;

/// Type URI of the request document an approver answers.
pub const REQUEST_TYPE: &str = <request::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// Type URI of the decision document an approver returns.
pub const DECISION_TYPE: &str = <decision::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The proof purpose a consent request is signed under: the issuing node's
/// operational key, under `authentication` (VTI-KEY-106/107).
pub const REQUEST_PROOF_PURPOSE: &str = "authentication";

/// Length of the match code, in hex characters. UI-only: there is no wire
/// field, so every surface showing one must agree on this.
pub const MATCH_CODE_LEN: usize = 6;

/// Multihash prefix for SHA-256 with a 32-byte digest.
const MULTIHASH_SHA2_256_32: [u8; 2] = [0x12, 0x20];

/// Why a request could not be read, or would not be answered.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TaskConsentError {
    /// `payloadDigest` is not a multibase-encoded SHA-256 multihash.
    #[error("payloadDigest is not a multibase sha2-256 multihash: {0}")]
    Digest(String),
    /// The input holds no request document.
    #[error("no task-consent request found in the input")]
    NoRequest,
    /// The document or its payload does not match the published schema.
    #[error("not a valid task-consent/request/0.1 document: {0}")]
    Malformed(String),
    /// The proof is missing or does not verify.
    #[error("the request's proof does not verify")]
    ProofInvalid,
    /// The proof declares a purpose other than `authentication`. A consent
    /// request is an operational document of its node, signed with the node's
    /// operational key under `authentication` (VTI-KEY-106/107); only the
    /// approver's *decision* is an assertion.
    #[error("the request's proof declares proofPurpose {0}, not authentication")]
    WrongProofPurpose(String),
    /// The proof verifies, but under a key the document's issuer does not
    /// control.
    #[error("the request is signed by {signer}, not by its issuer {issuer}")]
    SignerNotIssuer {
        /// The DID whose key made the proof.
        signer: String,
        /// The DID the document names as its issuer.
        issuer: String,
    },
    /// The request was issued by a node other than the one the approver named.
    #[error("the request was issued by {actual}, not by {expected}")]
    WrongIssuer {
        /// The node the approver expected.
        expected: String,
        /// The node that issued the request.
        actual: String,
    },
    /// The request is addressed to somebody else.
    #[error("the request is addressed to {actual}, not to this approver ({expected})")]
    WrongRecipient {
        /// The approver's own DID.
        expected: String,
        /// The DID the request is addressed to.
        actual: String,
    },
    /// The request's window has closed; the node has discarded it.
    #[error("the request expired at {}", crate::error::instant_text(*.0))]
    Expired(std::time::SystemTime),
}

/// The operator's comparison code for a `payloadDigest`: the first
/// [`MATCH_CODE_LEN`] hex characters of the **digest bytes**.
///
/// A `digestMultibase` always begins `zQm` — the base58btc marker and the
/// sha2-256 multihash prefix — so slicing the encoded string would spend half
/// the code on a constant while still looking random: about 17.6 bits where
/// the operator believes they compare about 35. Decoding first restores the
/// entropy, and yields exactly `hex(digest)[..6]`, the code approver devices
/// have always shown.
pub fn match_code(payload_digest: &str) -> Result<String, TaskConsentError> {
    let (_base, bytes) = crate::bounded_multibase::decode(payload_digest)
        .map_err(|e| TaskConsentError::Digest(e.to_string()))?;
    let digest = bytes
        .strip_prefix(&MULTIHASH_SHA2_256_32)
        .filter(|d| d.len() == 32)
        .ok_or_else(|| TaskConsentError::Digest("not a 32-byte sha2-256 multihash".into()))?;
    Ok(crate::hex::lower(&digest[..MATCH_CODE_LEN.div_ceil(2)])[..MATCH_CODE_LEN].to_string())
}

/// Pick out the request documents in what an approver was handed.
///
/// Requests reach an approver pushed by the node, or relayed by the requester
/// from the refusal it received. So this accepts a request document, an array
/// of them, a refusal's `details` (`{"consentRequests": [...]}`), or an error
/// body carrying those details (`{"details": {"consentRequests": [...]}}`).
pub fn extract_requests(input: &Value) -> Vec<Value> {
    fn is_request(v: &Value) -> bool {
        v.get("type").and_then(Value::as_str) == Some(REQUEST_TYPE)
    }
    match input {
        Value::Array(items) => items.iter().filter(|v| is_request(v)).cloned().collect(),
        v if is_request(v) => vec![v.clone()],
        Value::Object(map) => map
            .get("consentRequests")
            .or_else(|| map.get("details").and_then(|d| d.get("consentRequests")))
            .map(extract_requests)
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// A `task-consent/request/0.1` document as received: unverified.
#[derive(Debug, Clone)]
pub struct ConsentRequest {
    raw: Value,
}

impl ConsentRequest {
    /// Wrap a request document exactly as it was received.
    pub fn new(raw: Value) -> Self {
        Self { raw }
    }

    /// The DID the document names as its recipient, if any — for choosing
    /// which of several relayed requests is addressed to this approver before
    /// verifying it.
    pub fn recipient(&self) -> Option<&str> {
        self.raw.get("recipient").and_then(Value::as_str)
    }
}

#[cfg(feature = "client")]
impl ConsentRequest {
    /// Verify the request and read it.
    ///
    /// Refuses unless the document is a request that matches its schema, its
    /// proof verifies under the `authentication` purpose, the proof's signer
    /// is the document's issuer, that
    /// issuer is `expected_issuer`, the document is addressed to `approver`,
    /// and it has not expired at `now`.
    ///
    /// The issuer check is what makes the rest meaningful: anyone can sign a
    /// well-formed request, so a request is only worth answering when it comes
    /// from the node the approver means to answer.
    pub async fn verify(
        self,
        expected_issuer: &str,
        approver: &str,
        resolver: &crate::trust_task_proof::TrustTaskVmResolver,
        now: std::time::SystemTime,
    ) -> Result<VerifiedConsentRequest, TaskConsentError> {
        let doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(self.raw.clone())
            .map_err(|e| TaskConsentError::Malformed(e.to_string()))?;
        if doc.type_uri.to_string() != REQUEST_TYPE {
            return Err(TaskConsentError::Malformed(format!(
                "document type is {}",
                doc.type_uri
            )));
        }

        // Over the request as received, never a re-serialisation of `doc`
        // (VTI-45).
        let signer = crate::trust_task_proof::verify_trust_task_issuer(&self.raw, resolver)
            .await
            .map_err(|e| match e {
                crate::trust_task_proof::DiProofError::NotIssuer { signer } => {
                    TaskConsentError::SignerNotIssuer {
                        signer,
                        issuer: doc.issuer.clone().unwrap_or_default(),
                    }
                }
                _ => TaskConsentError::ProofInvalid,
            })?;
        // The purpose is part of the signed proof configuration, so once the
        // proof verifies it is the node's own declaration: one proof's, or that
        // of every member of a proof set (framework SPEC §4.7.4), as a node
        // with a second key signs.
        let proofs = match self.raw.get("proof") {
            Some(Value::Array(set)) => set.as_slice(),
            Some(one) => std::slice::from_ref(one),
            None => &[],
        };
        let wrong = proofs
            .iter()
            .map(|p| {
                p.get("proofPurpose")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
            })
            .find(|purpose| *purpose != REQUEST_PROOF_PURPOSE);
        if let Some(purpose) = wrong {
            return Err(TaskConsentError::WrongProofPurpose(purpose.to_string()));
        }
        let issuer = doc.issuer.clone().unwrap_or_default();
        if signer != issuer {
            // The same DID, spelled with a different `src`.
            return Err(TaskConsentError::SignerNotIssuer { signer, issuer });
        }
        if issuer != expected_issuer {
            return Err(TaskConsentError::WrongIssuer {
                expected: expected_issuer.to_string(),
                actual: issuer,
            });
        }
        let recipient = doc.recipient.clone().unwrap_or_default();
        if recipient != approver {
            return Err(TaskConsentError::WrongRecipient {
                expected: approver.to_string(),
                actual: recipient,
            });
        }

        // Read the payload as received, against the schema, before parsing it.
        crate::schema_cache::check_payload::<request::Payload>(&doc.payload)
            .map_err(|e| TaskConsentError::Malformed(e.to_string()))?;
        let payload: request::Payload = serde_json::from_value(doc.payload.clone())
            .map_err(|e| TaskConsentError::Malformed(e.to_string()))?;
        // As an instant: the received text may carry any offset.
        let expires_at = payload.expires_at.system_time();
        if expires_at <= now {
            return Err(TaskConsentError::Expired(expires_at));
        }
        let match_code = match_code(&payload.payload_digest)?;

        Ok(VerifiedConsentRequest {
            issuer,
            payload,
            match_code,
        })
    }
}

/// A request whose proof, issuer, recipient and expiry have been checked. Only
/// [`ConsentRequest::verify`] makes one.
#[derive(Debug, Clone)]
pub struct VerifiedConsentRequest {
    issuer: String,
    payload: request::Payload,
    match_code: String,
}

impl VerifiedConsentRequest {
    /// The node that issued the request, and that the decision goes back to.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The request payload: what is being asked, by whom, and its effects.
    pub fn payload(&self) -> &request::Payload {
        &self.payload
    }

    /// The code to compare against the requester's screen.
    pub fn match_code(&self) -> &str {
        &self.match_code
    }

    /// The decision payload answering this request.
    ///
    /// Echoes the request's challenge and digest; the node matches the decision
    /// to its pending request by those two and nothing else. `reason` is at
    /// most 500 characters.
    pub fn decision(
        &self,
        approve: bool,
        reason: Option<&str>,
    ) -> Result<decision::Payload, TaskConsentError> {
        let malformed = |e: &dyn std::fmt::Display| TaskConsentError::Malformed(e.to_string());
        decision::Payload::builder()
            .challenge(
                decision::PayloadChallenge::try_from(self.payload.challenge.to_string())
                    .map_err(|e| malformed(&e))?,
            )
            .decision(if approve {
                decision::Decision::Approve
            } else {
                decision::Decision::Deny
            })
            .payload_digest(
                decision::DigestMultibase::try_from(self.payload.payload_digest.to_string())
                    .map_err(|e| malformed(&e))?,
            )
            .reason(
                reason
                    .map(|r| decision::PayloadReason::try_from(r.to_string()))
                    .transpose()
                    .map_err(|e| malformed(&e))?,
            )
            .try_into()
            .map_err(|e: decision::error::ConversionError| malformed(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest_of(bytes: [u8; 32]) -> String {
        let mut mh = MULTIHASH_SHA2_256_32.to_vec();
        mh.extend_from_slice(&bytes);
        multibase::encode(multibase::Base::Base58Btc, mh)
    }

    #[test]
    fn match_code_reads_the_digest_bytes_not_the_encoding() {
        let mut bytes = [0u8; 32];
        bytes[..3].copy_from_slice(&[0xab, 0xcd, 0xef]);
        let digest = digest_of(bytes);
        assert!(digest.starts_with("zQm"), "{digest}");
        assert_eq!(match_code(&digest).unwrap(), "abcdef");
    }

    #[test]
    fn match_code_refuses_a_digest_that_is_not_sha2_256() {
        assert!(match_code("not-multibase!").is_err());
        let short = multibase::encode(multibase::Base::Base58Btc, [0x12, 0x20, 1, 2, 3]);
        assert!(matches!(
            match_code(&short),
            Err(TaskConsentError::Digest(_))
        ));
    }

    #[test]
    fn extract_requests_accepts_every_relayed_shape() {
        let req = serde_json::json!({ "type": REQUEST_TYPE, "payload": {} });
        let other = serde_json::json!({ "type": DECISION_TYPE });
        assert_eq!(extract_requests(&req).len(), 1);
        assert_eq!(extract_requests(&serde_json::json!([req, other])).len(), 1);
        assert_eq!(
            extract_requests(&serde_json::json!({ "consentRequests": [req] })).len(),
            1
        );
        assert_eq!(
            extract_requests(&serde_json::json!({ "details": { "consentRequests": [req] } })).len(),
            1
        );
        assert!(extract_requests(&other).is_empty());
    }

    /// A request signed as an assertion — a valid proof, by the right node, to
    /// the right approver — is still refused: a consent request is signed
    /// under `authentication`.
    ///
    /// Signs by hand for `assertionMethod` rather than through
    /// `build_signed_with`/`sign_in_place_with`, which now (correctly, for a
    /// `task-consent/request` — an operational document, not one of the
    /// registry's attestation types) always picks `authentication` itself.
    /// The adversarial case this test exists for needs the wrong purpose on
    /// purpose.
    #[cfg(feature = "client")]
    #[tokio::test]
    async fn a_request_signed_as_an_assertion_is_refused() {
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
        use affinidi_secrets_resolver::secrets::Secret;

        let seed = [0x7a; 32];
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let node = format!(
            "did:key:{}",
            crate::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
        );
        let vm = crate::trust_task_sign::did_key_to_vm(&node).unwrap();
        let approver = "did:example:approver";

        let mut doc = crate::trust_task_sign::build_unsigned(
            REQUEST_TYPE,
            serde_json::json!({}),
            &node,
            approver,
        )
        .unwrap();
        let mut signer = Secret::generate_ed25519(Some(&vm), Some(&seed));
        signer.id = vm;
        let signing_doc = serde_json::to_value(&doc).unwrap();
        let di_proof = DataIntegrityProof::sign(
            &signing_doc,
            &signer,
            SignOptions::new().with_proof_purpose("assertionMethod"),
        )
        .await
        .unwrap();
        doc.proof = Some(serde_json::from_value(serde_json::to_value(&di_proof).unwrap()).unwrap());
        let raw: Value = serde_json::to_value(&doc).unwrap();
        assert_eq!(raw["proof"]["proofPurpose"], "assertionMethod");

        let refused = ConsentRequest::new(raw)
            .verify(
                &node,
                approver,
                &crate::trust_task_proof::TrustTaskVmResolver::did_key_only(),
                affinidi_time::now(),
            )
            .await;
        assert!(
            matches!(&refused, Err(TaskConsentError::WrongProofPurpose(p)) if p == "assertionMethod"),
            "{refused:?}"
        );
    }

    /// A party with an Ed25519 and an ML-DSA key, which signs with a proof set
    /// of both.
    #[cfg(all(feature = "client", feature = "session"))]
    fn two_keys() -> (String, crate::trust_task_sign::HolderKey) {
        let bundle = crate::did_peer::mint_pq_client_peer(None).unwrap();
        let key = crate::did_peer::pq_client_holder_key(&bundle).unwrap();
        (bundle.did, key)
    }

    /// The payload of a request, valid for an hour.
    #[cfg(all(feature = "client", feature = "session"))]
    fn asked() -> Value {
        let ends = affinidi_time::now() + std::time::Duration::from_secs(3600);
        serde_json::json!({
            "taskType": "https://trusttasks.org/spec/policy/upsert/0.3",
            "requester": "did:key:z6MkA",
            "challenge": "c".repeat(64),
            "payloadDigest": digest_of([0xab; 32]),
            "sideEffects": "mutating",
            "exposure": { "actsAsSubject": false, "discloses": "none" },
            "effects": [{ "kind": "k", "summary": "E" }],
            "approverSet": "admins", "minApprovals": 1, "excludeRequester": true,
            "expiresAt": affinidi_time::format_rfc3339_secs(ends).unwrap(),
        })
    }

    /// `payload` as a document of `type_uri` from `key`'s holder to `to`, signed.
    #[cfg(all(feature = "client", feature = "session"))]
    async fn signed(
        type_uri: &str,
        payload: Value,
        key: &crate::trust_task_sign::HolderKey,
        to: &str,
    ) -> Value {
        let mut doc =
            crate::trust_task_sign::build_unsigned(type_uri, payload, key.holder_did(), to)
                .unwrap();
        crate::trust_task_sign::sign_in_place_with(&mut doc, key)
            .await
            .unwrap();
        serde_json::to_value(&doc).unwrap()
    }

    /// A node with two keys signs its request with both. The approver reads it,
    /// and an approver with two keys answers with both: the node's check of an
    /// approval takes that set too.
    #[cfg(all(feature = "client", feature = "session"))]
    #[tokio::test]
    async fn a_request_and_its_decision_may_each_carry_a_proof_set() {
        use crate::trust_task_proof::{TrustTaskVmResolver, verify_approval_proof_value};

        let resolver = TrustTaskVmResolver::did_key_only();
        let (node, node_key) = two_keys();
        let (approver, approver_key) = two_keys();
        let read = async |raw: Value| {
            ConsentRequest::new(raw)
                .verify(&node, &approver, &resolver, affinidi_time::now())
                .await
        };

        let good = signed(REQUEST_TYPE, asked(), &node_key, &approver).await;
        assert_eq!(good["proof"].as_array().map(Vec::len), Some(2), "{good}");
        let verified = read(good.clone()).await.unwrap();
        assert_eq!(verified.issuer(), node);

        // A proof of the same key over another document: well formed, and wrong.
        let elsewhere = signed(REQUEST_TYPE, asked(), &node_key, &approver).await;
        for i in 0..2 {
            let mut broken = good.clone();
            broken["proof"][i] = elsewhere["proof"][i].clone();
            let mut unknown = good.clone();
            unknown["proof"][i]["cryptosuite"] = serde_json::json!("made-up-2099");
            let mut purpose = good.clone();
            purpose["proof"][i]["proofPurpose"] = serde_json::json!("assertionMethod");
            for (why, bad) in [
                ("broken", broken),
                ("unknown suite", unknown),
                ("another purpose", purpose),
            ] {
                let refused = read(bad).await;
                assert!(
                    matches!(refused, Err(TaskConsentError::ProofInvalid)),
                    "{why}, member {i}: {refused:?}"
                );
            }
        }
        let mut empty = good.clone();
        empty["proof"] = serde_json::json!([]);
        assert!(read(empty).await.is_err());

        // A good set, made as an assertion.
        let mut asserted = good;
        crate::trust_task_sign::sign_object_for_assertion(&mut asserted, &node_key)
            .await
            .unwrap();
        assert_eq!(asserted["proof"].as_array().map(Vec::len), Some(2));
        let refused = read(asserted).await;
        assert!(
            matches!(&refused, Err(TaskConsentError::WrongProofPurpose(p)) if p == "assertionMethod"),
            "{refused:?}"
        );

        let decision = serde_json::to_value(verified.decision(true, None).unwrap()).unwrap();
        let answer = signed(DECISION_TYPE, decision, &approver_key, &node).await;
        assert_eq!(answer["proof"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            verify_approval_proof_value(&answer, &resolver)
                .await
                .unwrap(),
            approver
        );
    }
}
