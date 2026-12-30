//! The proof on a reply received over HTTPS.
//!
//! # Why this exists
//!
//! A session (DIDComm, TSP) authenticates the peer: the envelope names the
//! sender, and `vta_sdk::client::VtaClient` additionally verifies the reply's
//! proof. A POST to `{base}/trust-tasks` has neither. The only thing that says
//! the answer came from the community is the connection, and over TLS that is a
//! host name, not a DID: whoever terminates TLS, a proxy on the path, or a
//! server the base URL was wrongly pointed at can write any answer it likes. A
//! client that acts on it (a roster, a join decision, a key to seal to, a "not
//! found" that steers its next call) is acting on bytes.
//!
//! Every Trust Task answer a VTC gives is signed with its `authentication` key
//! (VTI-KEY-106), including refusals. This module is the client's half: an
//! HTTPS answer is believed only when it carries a proof that verifies, was made
//! by the DID this client was configured to talk to, and answers the request
//! this client sent.
//!
//! # What is checked, in order
//!
//! Nothing here is new cryptography. The proof, or proof set, is verified by
//! [`vta_sdk::trust_task_proof::verify_trust_task_reply`], the same call
//! `VtaClient` makes for a VTA's replies: every proof of a set must verify, every
//! one must name one signer and one purpose, each key is resolved under the
//! relationship the proof names (VTI-KEY-022), and a signer whose DID declares
//! the `pq` posture must carry a proof under each algorithm it publishes. This
//! module adds the checks that are the client's own, and runs the cheap ones
//! first so a hostile reply cannot make the client resolve a DID of its choosing:
//!
//! 1. the reply is a document and carries a proof;
//! 2. every proof is under a cryptosuite a VTC replies with
//!    ([`ACCEPTED_SUITES`]), declares `authentication`, and names a key of the
//!    community's DID. A proof by another DID is refused **before** any
//!    resolution of that DID;
//! 3. the reply's `threadId` is the `id` of the request that was sent, so a
//!    genuine, signed answer to an earlier request cannot be replayed as the
//!    answer to this one;
//! 4. the proofs verify, and the proven signer is the community's DID;
//! 5. when the community's DID document separates its keys by role (it
//!    declares key level 2 or 3, or binds `keyRoles`), every key that made the
//!    proof is bound to `operational` (VTI-KEY-087, VTI-KEY-088). An
//!    `attestation` key signs attestation artefacts and nothing else
//!    (VTI-KEY-081), so a document that lists one under `authentication` does
//!    not make its signature on a reply believable. A level-1 community is
//!    judged by the relationship alone, as before.
//!
//! Anything else is [`VtcError::UnverifiedReply`](crate::VtcError::UnverifiedReply)
//! and the reply is discarded: there is no "log and continue".
//!
//! # Not covered here
//!
//! - **A reply that is not a Trust Task document**, such as the portal's
//!   `member/sign-in/config`: it has no proof to verify.

use serde_json::Value;
use vta_sdk::key_assurance::approver::{ApproverMethodError, require_approver_method};
use vta_sdk::key_assurance::{RoleSeparationError, separates_keys_by_role};
use vta_sdk::trust_task_proof::{DiProofError, TrustTaskVmResolver, verify_trust_task_reply};

use crate::VtcClient;
use crate::VtcError;

/// The Data Integrity cryptosuites a reply from a VTC may carry:
/// `eddsa-jcs-2022` for a classical community, and `mldsa44-jcs-2024`,
/// `mldsa65-jcs-2024` or `mldsa87-jcs-2024` as a member of the proof set a
/// community on a hybrid or post-quantum posture signs with (a hybrid signer of
/// `vta/contexts/secrets/2.0` uses ML-DSA-65). The same four the mobile agent
/// accepts on a reply (`vta-mobile-core`'s `REPLY_CRYPTOSUITES`).
///
/// A proof under any other suite refuses the reply before any DID is resolved.
/// This list is only that pre-check: which of these a given signer must use,
/// and whether a set is complete for the posture its DID declares, is decided
/// by [`verify_trust_task_reply`].
pub const ACCEPTED_SUITES: &[&str] = &[
    "eddsa-jcs-2022",
    "mldsa44-jcs-2024",
    "mldsa65-jcs-2024",
    "mldsa87-jcs-2024",
];

/// The relationship a reply's proof is made for and its key is resolved under
/// (VTI-KEY-106: every response is signed for `authentication`).
const REPLY_PURPOSE: &str = "authentication";

/// Why a reply received over HTTPS was not believed.
///
/// [`Display`](std::fmt::Display) names the rule that failed; none of the detail
/// strings carries key material. A detail the reply itself supplied (a suite, a
/// purpose, a signer, a verifier's message about it) is shown escaped and
/// quoted, never as raw text a terminal would interpret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReplyRefusal {
    /// The body is not a Trust Task document.
    #[error("it is not a Trust Task document")]
    NotADocument,
    /// The document carries no `proof`: an unsigned answer is bytes, not evidence.
    #[error("it carries no proof")]
    Unsigned,
    /// The `proof` is not readable as a Data Integrity proof or proof set: an
    /// empty set, a member that is not a proof, a proof without a suite, purpose
    /// or verification method.
    #[error("its proof is malformed")]
    Malformed,
    /// A proof is under a cryptosuite a VTC does not reply with
    /// ([`ACCEPTED_SUITES`]), or one this build cannot read.
    #[error("its proof is under the cryptosuite {0:?}, which a reply is not accepted under")]
    UnsupportedSuite(String),
    /// A proof is made for a relationship other than `authentication`.
    #[error("its proof is made for {0:?}, not `authentication`")]
    WrongPurpose(String),
    /// The proof, or one member of the set, was made by a DID other than the
    /// community's.
    #[error("its proof is made by {signer:?}, not by the community's DID")]
    WrongSigner {
        /// The DID the proof names.
        signer: String,
    },
    /// The proof did not verify: a bad signature, a key the community's DID
    /// does not list under `authentication`, a set with a member that fails or
    /// one that was stripped of an algorithm the signer publishes.
    #[error("its proof does not verify: {0:?}")]
    BadProof(String),
    /// The community separates its keys by role (key level 2 or 3) and the
    /// proof, or one member of the set, was made by a key that is not bound to
    /// `operational`: an `attestation` key, a key of no role, or a key of an
    /// unregistered one. A community's answers are operational material
    /// (VTI-KEY-087, VTI-KEY-088), whatever relationship lists the key.
    #[error(
        "its proof is made by {method}, which is not bound to `operational`: a community that \
         separates its keys by role answers with its operational key (VTI-KEY-088)"
    )]
    NotOperational {
        /// The verification method the proof names.
        method: String,
    },
    /// The community's DID document has a `keyRoles` or `keyAssurance` that
    /// cannot be read, so the role of the signing key cannot be judged. A role
    /// that cannot be judged is not waived.
    #[error(
        "the community's DID document has a malformed `{0}`, so the signing key's role cannot be judged"
    )]
    RolesUnreadable(&'static str),
    /// The community's key could not be retrieved, so the proof was never
    /// checked. Not a verdict on the proof: but not believed either, and the
    /// request may have taken effect, so look before sending it again.
    #[error("the community's key could not be retrieved, so its proof was not checked: {0}")]
    KeyUnavailable(String),
    /// The reply is not the answer to the request that was sent: its `threadId`
    /// is not that request's `id`.
    #[error("it does not answer this request (threadId {got:?}, expected {expected})")]
    NotThisRequest {
        /// The `id` of the request that was sent.
        expected: String,
        /// The reply's `threadId`, if it has one.
        got: Option<String>,
    },
}

/// The most characters of a string the reply supplied that a refusal keeps.
const MAX_DETAIL_CHARS: usize = 200;

/// `text`, cut to [`MAX_DETAIL_CHARS`] characters (with `…` when cut): a detail
/// copied out of a reply into a refusal is bounded, so a hostile reply cannot
/// fill an operator's screen or log through it.
fn bounded(text: &str) -> String {
    let mut chars = text.chars();
    let kept: String = chars.by_ref().take(MAX_DETAIL_CHARS).collect();
    if chars.next().is_some() {
        format!("{kept}…")
    } else {
        kept
    }
}

/// The body of an HTTPS refusal that is not a document the community signed:
/// not JSON, or JSON with no proof (a rate limiter's `429`, a proxy's `502`, a
/// VTC's own refusal before a request is admitted, which it cannot sign).
///
/// Held for display only. There is no accessor: nothing can read a code, a
/// step-up or an "unsupported type" out of it, so whoever answers on the wire
/// cannot steer a caller with it. [`Display`](std::fmt::Display) shows it
/// escaped and cut to a bounded length.
#[derive(Clone, PartialEq, Eq)]
pub struct UnsignedBody(String);

impl UnsignedBody {
    pub(crate) fn new(text: &str) -> Self {
        Self(bounded(text))
    }
}

impl std::fmt::Display for UnsignedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.escape_debug())
    }
}

impl std::fmt::Debug for UnsignedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UnsignedBody({:?})", self.0)
    }
}

/// The DID before the fragment (and before a `did:scid` locator's `?src=`).
fn base_did(did_or_vm: &str) -> &str {
    let did = did_or_vm.split('#').next().unwrap_or(did_or_vm);
    did.split('?').next().unwrap_or(did)
}

/// The reason one verifier outcome is refused, in this client's terms.
fn refusal(e: DiProofError) -> ReplyRefusal {
    match e {
        DiProofError::NoProof => ReplyRefusal::Unsigned,
        DiProofError::NotDataIntegrity
        | DiProofError::NoDid
        | DiProofError::UnclassifiedVersion(_) => ReplyRefusal::Malformed,
        DiProofError::ResolverFailed(detail) => ReplyRefusal::KeyUnavailable(bounded(&detail)),
        DiProofError::UnsupportedDidMethod { method } => ReplyRefusal::KeyUnavailable(format!(
            "did:{method} is not a method this client resolves"
        )),
        DiProofError::NotIssuer { signer } => ReplyRefusal::WrongSigner {
            signer: bounded(&signer),
        },
        DiProofError::VerifyFailed(detail) => ReplyRefusal::BadProof(bounded(&detail)),
        DiProofError::WrongPurpose { expected } => ReplyRefusal::WrongPurpose(expected.to_string()),
        other => ReplyRefusal::BadProof(bounded(&other.to_string())),
    }
}

/// Check `received`, the JSON of a reply as it came off the wire, against what
/// this client expects: a proof, or a proof set, that verifies, by `vtc_did`,
/// on an answer to `request_id` (see the module documentation for the order).
///
/// Verified over `received`, never over a re-serialisation (VTI-45).
pub(crate) async fn check_reply(
    received: &Value,
    vtc_did: &str,
    request_id: &str,
    resolver: &TrustTaskVmResolver,
) -> Result<(), ReplyRefusal> {
    let object = received.as_object().ok_or(ReplyRefusal::NotADocument)?;
    let proof = match object.get("proof") {
        None | Some(Value::Null) => return Err(ReplyRefusal::Unsigned),
        Some(proof) => proof,
    };
    let members: Vec<&Value> = match proof {
        Value::Array(members) if members.is_empty() => return Err(ReplyRefusal::Malformed),
        Value::Array(members) => members.iter().collect(),
        single => vec![single],
    };
    let community = base_did(vtc_did);
    for member in members {
        let text = |name: &str| member.get(name).and_then(Value::as_str);
        let suite = text("cryptosuite").ok_or(ReplyRefusal::Malformed)?;
        if !ACCEPTED_SUITES.contains(&suite) {
            return Err(ReplyRefusal::UnsupportedSuite(bounded(suite)));
        }
        let purpose = text("proofPurpose").ok_or(ReplyRefusal::Malformed)?;
        if purpose != REPLY_PURPOSE {
            return Err(ReplyRefusal::WrongPurpose(bounded(purpose)));
        }
        let method = text("verificationMethod").ok_or(ReplyRefusal::Malformed)?;
        if base_did(method) != community {
            return Err(ReplyRefusal::WrongSigner {
                signer: bounded(base_did(method)),
            });
        }
    }

    let thread = object.get("threadId").and_then(Value::as_str);
    if thread != Some(request_id) {
        return Err(ReplyRefusal::NotThisRequest {
            expected: request_id.to_string(),
            got: thread.map(bounded),
        });
    }

    let signer = verify_trust_task_reply(received, resolver)
        .await
        .map_err(|e| match e {
            DiProofError::NotIssuer { signer } if base_did(&signer) == community => {
                ReplyRefusal::BadProof("the reply names another issuer, or none".into())
            }
            e => refusal(e),
        })?;
    // Every member already named the community's DID; the verifier's own answer
    // is the one that is believed.
    if base_did(&signer) != community {
        return Err(ReplyRefusal::WrongSigner {
            signer: bounded(&signer),
        });
    }
    require_operational(received, community, resolver).await
}

/// The role check (VTI-KEY-087, VTI-KEY-088): when the community's DID
/// document separates its keys by role (key level 2 or 3), every key that made
/// the proof is bound to `operational`.
///
/// A level-1 community, and a `did:key`, which is one key with no document, are
/// judged by the relationship alone, which the proof verification has already
/// done. The document is read from the resolver that verified the proof.
/// Anything this cannot read is refused: a role that cannot be judged is not
/// waived.
async fn require_operational(
    received: &Value,
    community: &str,
    resolver: &TrustTaskVmResolver,
) -> Result<(), ReplyRefusal> {
    let document = resolver
        .signer_document_value(community)
        .await
        .map_err(|e| ReplyRefusal::KeyUnavailable(e.to_string()))?;
    let Some(document) = document else {
        return Ok(());
    };
    let separates = separates_keys_by_role(&document).map_err(|e| match e {
        RoleSeparationError::MalformedKeyRoles => ReplyRefusal::RolesUnreadable("keyRoles"),
        _ => ReplyRefusal::RolesUnreadable("keyAssurance"),
    })?;
    if !separates {
        return Ok(());
    }
    let proof = &received["proof"];
    let members: Vec<&Value> = match proof {
        Value::Array(members) => members.iter().collect(),
        single => vec![single],
    };
    for member in members {
        let method = member
            .get("verificationMethod")
            .and_then(Value::as_str)
            .ok_or(ReplyRefusal::Malformed)?;
        // The document names its keys without a `did:scid` locator, which the proof
        // may carry (VTI-KEY-160).
        let key = vta_sdk::did_scid::strip_src(method);
        require_approver_method(&document, &key).map_err(|e| match e {
            ApproverMethodError::Malformed(member) => ReplyRefusal::RolesUnreadable(member),
            _ => ReplyRefusal::NotOperational {
                method: method.to_string(),
            },
        })?;
    }
    Ok(())
}

/// The `id` of a request document: the `threadId` its answer carries.
///
/// A document with none cannot be matched to an answer, so nothing is sent.
pub(crate) fn request_id(document: &Value) -> Result<String, VtcError> {
    document
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            VtcError::InvalidPayload(
                "the document has no `id`, so its answer cannot be matched to it".into(),
            )
        })
}

/// [`request_id`] for a document held as text.
pub(crate) fn request_id_of_text(document: &str) -> Result<String, VtcError> {
    let parsed: Value = serde_json::from_str(document)
        .map_err(|e| VtcError::InvalidPayload(format!("not a Trust Task document: {e}")))?;
    request_id(&parsed)
}

/// An HTTPS reply once [`VtcClient::verify_https_reply`] has held it to the
/// checks in the module documentation. Nothing else constructs one, so a call
/// site reads an answer only through the check: one that skipped it would hold
/// text, not this.
#[derive(Debug)]
pub(crate) enum HttpsReply {
    /// A Trust Task document whose proof verified as the community's, answering
    /// the request that was sent: a success, or a refusal.
    Verified(VerifiedReply),
    /// A refusal (a status outside 2xx) whose body is not a document the
    /// community signed: not JSON at all (a proxy's `502` page), or JSON with no
    /// proof (the VTC's own rate limiter's `429`, its `client_address` refusals,
    /// which it cannot sign before admission). It says nothing a caller can act
    /// on beyond the status, and the body is never read as a document: it is
    /// kept for display only.
    NonDocumentFailure {
        /// The HTTP status.
        status: u16,
        /// The body, for display only.
        body: UnsignedBody,
    },
}

impl HttpsReply {
    /// The verified document, or the non-document failure as the
    /// [`VtcError::HttpStatus`] it is: a status, with a body no refusal reader
    /// parses.
    pub(crate) fn into_verified(self) -> Result<VerifiedReply, VtcError> {
        match self {
            Self::Verified(reply) => Ok(reply),
            Self::NonDocumentFailure { status, body } => Err(VtcError::HttpStatus { status, body }),
        }
    }
}

/// A Trust Task document received over HTTPS whose proof verified as the
/// community's and whose `threadId` is the request's `id`. Constructed only by
/// [`VtcClient::verify_https_reply`].
#[derive(Debug)]
pub(crate) struct VerifiedReply {
    status: u16,
    document: Value,
    text: String,
}

impl VerifiedReply {
    /// The HTTP status the document came with.
    pub(crate) fn status(&self) -> u16 {
        self.status
    }

    /// Whether the status is a success (2xx). A `trust-task-error` document
    /// may still come with one.
    pub(crate) fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The document, as received.
    pub(crate) fn document(&self) -> &Value {
        &self.document
    }

    /// The document as the text it arrived as.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Whether the document is a `trust-task-error`.
    pub(crate) fn is_error_document(&self) -> bool {
        self.document
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("/trust-task-error/"))
    }

    /// The document read as a Trust Task document.
    pub(crate) fn trust_task(&self) -> Result<trust_tasks_rs::TrustTask<Value>, VtcError> {
        serde_json::from_value(self.document.clone()).map_err(|e| VtcError::Http {
            status: self.status,
            body: format!("not a Trust Task document ({e}): {}", self.text),
        })
    }

    /// The document's `payload` (`null` when it has none).
    pub(crate) fn into_payload(self) -> Value {
        match self.document {
            Value::Object(mut object) => object.remove("payload").unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    /// This document as a refusal: [`VtcError::Http`] carrying it as its
    /// body, which [`crate::git_ns::task_error`] reads the community's code
    /// from. Only a verified document is ever a refusal with a code.
    pub(crate) fn into_refusal(self) -> VtcError {
        VtcError::Http {
            status: self.status,
            body: self.text,
        }
    }
}

impl VtcClient {
    /// Hold the reply `text` (HTTP `status`) to a document posted over HTTPS to
    /// the checks in the module documentation, and return what may be read.
    ///
    /// - A success (2xx) must be a Trust Task document that passes, or it is
    ///   refused, signed or not.
    /// - A refusal (outside 2xx) that carries a proof must pass too: one that
    ///   names another signer, does not verify or answers another request is
    ///   refused. A refusal decides what the caller does next (a step-up, a
    ///   "not found" branch, a retry at an older version, a step down to an
    ///   older sealing suite), so only the community's own is read as one.
    /// - A refusal with no proof (not JSON, a JSON body without one: a proxy's
    ///   `502`, the VTC's own rate limiter's `429`) says nothing a caller can
    ///   act on beyond the status, and comes back as
    ///   [`HttpsReply::NonDocumentFailure`], its body kept for display only.
    ///
    /// `request_id` is the `id` of the document that was sent.
    pub(crate) async fn verify_https_reply(
        &self,
        request_id: &str,
        status: u16,
        text: &str,
    ) -> Result<HttpsReply, VtcError> {
        let unverified = |reason| VtcError::UnverifiedReply {
            vtc_did: self.vtc_did.clone(),
            status,
            reason,
        };
        let success = (200..300).contains(&status);
        let status_only = || {
            Ok(HttpsReply::NonDocumentFailure {
                status,
                body: UnsignedBody::new(text),
            })
        };
        let Ok(received) = serde_json::from_str::<Value>(text) else {
            return if success {
                Err(unverified(ReplyRefusal::NotADocument))
            } else {
                status_only()
            };
        };
        let resolver = match &self.reply_resolver {
            Some(resolver) => resolver.clone(),
            // The process's shared resolver, as `PNM_RESOLVER_URL` configures
            // it: a did:webvh VTC is fetched once and answered from cache.
            // Without one a did:key community still verifies, and any other is
            // refused as `KeyUnavailable`.
            None => TrustTaskVmResolver::from_optional(
                vta_sdk::resolver::shared_did_resolver_from_env().await.ok(),
            ),
        };
        match check_reply(&received, &self.vtc_did, request_id, &resolver).await {
            Ok(()) => {}
            // Unsigned is not forged: the VTC answers a request it has not
            // admitted (its rate limiter, its `client_address` gate) with JSON
            // it cannot sign. Only the status is believed, and the body is never
            // read as a refusal. Both reasons are decided before any resolution.
            Err(ReplyRefusal::Unsigned | ReplyRefusal::NotADocument) if !success => {
                return status_only();
            }
            Err(reason) => return Err(unverified(reason)),
        }
        Ok(HttpsReply::Verified(VerifiedReply {
            status,
            document: received,
            text: text.to_string(),
        }))
    }

    /// Resolve the keys a reply's proof names through `resolver`, in place of
    /// the process's shared DID resolver.
    ///
    /// For a deployment that runs its own resolution, and for a test whose
    /// community has no published DID: seed a `DIDCacheClient` with its
    /// document and hand it in through `TrustTaskVmResolver::new`. The checks
    /// that follow are unchanged.
    #[must_use]
    pub fn with_reply_resolver(mut self, resolver: TrustTaskVmResolver) -> Self {
        self.reply_resolver = Some(resolver);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{FakeVtc, Level2Document};
    use serde_json::json;

    const TYPE: &str = "https://trusttasks.org/spec/vtc/members/list/0.2";
    const THREAD: &str = "urn:uuid:11111111-2222-4333-8444-555555555555";

    async fn check(vtc: &FakeVtc, claimed: &str, reply: &Value) -> Result<(), ReplyRefusal> {
        check_reply(reply, claimed, THREAD, &vtc.resolver).await
    }

    async fn answer(vtc: &FakeVtc) -> Value {
        vtc.answer(TYPE, THREAD, json!({ "items": [] })).await
    }

    /// Flip the last character of a proof's `proofValue`.
    fn corrupt(proof: &mut Value) {
        let value = proof["proofValue"].as_str().unwrap().to_string();
        let last = value.chars().last().unwrap();
        let swapped = if last == 'A' { 'B' } else { 'A' };
        proof["proofValue"] = json!(format!("{}{swapped}", &value[..value.len() - 1]));
    }

    #[tokio::test]
    async fn a_classical_reply_by_the_community_is_accepted() {
        let vtc = FakeVtc::classical().await;
        check(&vtc, &vtc.did, &answer(&vtc).await).await.unwrap();
    }

    #[tokio::test]
    async fn a_hybrid_proof_set_by_the_community_is_accepted() {
        let vtc = FakeVtc::hybrid().await;
        let reply = answer(&vtc).await;
        let suites: Vec<_> = reply["proof"]
            .as_array()
            .expect("a set")
            .iter()
            .map(|p| p["cryptosuite"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(suites, ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
        check(&vtc, &vtc.did, &reply).await.unwrap();
    }

    /// The suites of `reply`'s proof set, in order.
    fn suites(reply: &Value) -> Vec<String> {
        reply["proof"]
            .as_array()
            .expect("a set")
            .iter()
            .map(|p| p["cryptosuite"].as_str().unwrap().to_string())
            .collect()
    }

    /// A hybrid signer of `vta/contexts/secrets/2.0` signs with ML-DSA-65
    /// (#3508): its replies are believed.
    #[tokio::test]
    async fn an_ed25519_and_ml_dsa_65_proof_set_by_the_community_is_accepted() {
        let vtc = FakeVtc::hybrid_ml_dsa_65().await;
        let reply = answer(&vtc).await;
        assert_eq!(suites(&reply), ["eddsa-jcs-2022", "mldsa65-jcs-2024"]);
        check(&vtc, &vtc.did, &reply).await.unwrap();
    }

    #[tokio::test]
    async fn an_ed25519_and_ml_dsa_87_proof_set_by_the_community_is_accepted() {
        let vtc = FakeVtc::hybrid_ml_dsa_87().await;
        let reply = answer(&vtc).await;
        assert_eq!(suites(&reply), ["eddsa-jcs-2022", "mldsa87-jcs-2024"]);
        check(&vtc, &vtc.did, &reply).await.unwrap();
    }

    #[test]
    fn the_accepted_suites_are_the_ones_a_reply_is_signed_with() {
        assert_eq!(
            ACCEPTED_SUITES,
            [
                "eddsa-jcs-2022",
                "mldsa44-jcs-2024",
                "mldsa65-jcs-2024",
                "mldsa87-jcs-2024"
            ]
        );
    }

    /// A client of `vtc` over HTTPS, checking replies against its keys.
    fn client_of(vtc: &FakeVtc) -> VtcClient {
        vtc.trusted_by(VtcClient::anonymous("https://vtc.invalid/v1", &vtc.did))
    }

    /// An unsigned JSON refusal, whatever its shape, is a status and nothing
    /// more: an `{"error":"unsupportedType"}` comes back as
    /// [`VtcError::HttpStatus`], which no refusal reader parses, so a caller
    /// that might step down a version (or a sealing suite) on a code finds none.
    #[tokio::test]
    async fn an_unsigned_json_refusal_of_any_shape_is_only_a_status() {
        let vtc = FakeVtc::classical().await;
        let client = client_of(&vtc);
        for body in [
            r#"{"error":"unsupportedType"}"#,
            r#"{"type":"https://trusttasks.org/spec/trust-task-error/0.6","payload":{"code":"unsupportedType","details":{"stepUpRequest":{}}}}"#,
            r#"["unsupportedType"]"#,
            r#""unsupportedType""#,
        ] {
            let err = client
                .verify_https_reply(THREAD, 400, body)
                .await
                .unwrap()
                .into_verified()
                .unwrap_err();
            assert!(
                matches!(err, VtcError::HttpStatus { status: 400, .. }),
                "{body}: {err:?}"
            );
            assert_eq!(crate::git_ns::task_error(&err), None, "{body}");
            assert_eq!(crate::git_ns::step_up_request(&err), None, "{body}");
        }
    }

    /// The VTC's own throttle is unsigned JSON (it refuses before admission,
    /// so it cannot sign): it reads as the `429` it is, not as a forgery.
    #[tokio::test]
    async fn the_vtcs_unsigned_throttle_is_a_429() {
        let vtc = FakeVtc::classical().await;
        let body = r#"{"error":"rate_limited","limiter":"trust_tasks","message":"slow down","retry_after_secs":3}"#;
        let err = client_of(&vtc)
            .verify_https_reply(THREAD, 429, body)
            .await
            .unwrap()
            .into_verified()
            .unwrap_err();
        assert!(
            matches!(err, VtcError::HttpStatus { status: 429, .. }),
            "{err:?}"
        );
        assert_eq!(err.http_status(), Some(429));
    }

    /// A refusal that carries a proof is held to it: one by another DID is
    /// refused, not demoted to a status.
    #[tokio::test]
    async fn a_signed_refusal_by_another_did_is_refused() {
        let vtc = FakeVtc::classical().await;
        let other = FakeVtc::classical_seeded(0x77).await;
        let forged = other.answer(TYPE, THREAD, json!({})).await.to_string();
        let err = client_of(&vtc)
            .verify_https_reply(THREAD, 400, &forged)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                VtcError::UnverifiedReply {
                    status: 400,
                    reason: ReplyRefusal::WrongSigner { .. },
                    ..
                }
            ),
            "{err:?}"
        );
    }

    /// A success that is JSON but unsigned is refused, never believed.
    #[tokio::test]
    async fn an_unsigned_json_success_is_refused() {
        let vtc = FakeVtc::classical().await;
        let bare = vtc.reply(TYPE, THREAD, json!({ "items": [] })).to_string();
        let err = client_of(&vtc)
            .verify_https_reply(THREAD, 200, &bare)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                VtcError::UnverifiedReply {
                    status: 200,
                    reason: ReplyRefusal::Unsigned,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    /// A detail the reply supplied is shown escaped and bounded.
    #[test]
    fn a_detail_from_the_reply_is_escaped_and_bounded() {
        let shown = ReplyRefusal::UnsupportedSuite("x\u{1b}[2J".into()).to_string();
        assert!(!shown.contains('\u{1b}'), "{shown}");
        let long = bounded(&"a".repeat(1000));
        assert_eq!(long.chars().count(), MAX_DETAIL_CHARS + 1);
        let body = UnsignedBody::new("line\u{1b}[2J").to_string();
        assert!(!body.contains('\u{1b}'), "{body}");
    }

    /// A refusal that is not JSON (a proxy's page) is passed on as what it is,
    /// and never read as a document; a success that is not JSON is refused.
    #[tokio::test]
    async fn only_a_refusal_that_is_not_json_passes_unverified() {
        let vtc = FakeVtc::classical().await;
        let client = client_of(&vtc);
        let reply = client
            .verify_https_reply(THREAD, 502, "<html>Bad Gateway</html>")
            .await
            .unwrap();
        assert!(matches!(
            reply,
            HttpsReply::NonDocumentFailure { status: 502, .. }
        ));
        assert!(matches!(
            reply.into_verified().unwrap_err(),
            VtcError::HttpStatus { status: 502, .. }
        ));
        let err = client
            .verify_https_reply(THREAD, 200, "ok")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            VtcError::UnverifiedReply {
                reason: ReplyRefusal::NotADocument,
                ..
            }
        ));
    }

    /// A signed answer comes back verified, its payload readable only from
    /// the verified form.
    #[tokio::test]
    async fn a_signed_answer_is_returned_verified() {
        let vtc = FakeVtc::classical().await;
        let text = answer(&vtc).await.to_string();
        let reply = client_of(&vtc)
            .verify_https_reply(THREAD, 200, &text)
            .await
            .unwrap()
            .into_verified()
            .unwrap();
        assert!(reply.is_success() && !reply.is_error_document());
        assert_eq!(reply.into_payload(), json!({ "items": [] }));
    }

    #[tokio::test]
    async fn a_tampered_body_is_refused() {
        let vtc = FakeVtc::classical().await;
        let mut reply = answer(&vtc).await;
        reply["payload"] = json!({ "items": [{ "did": "did:example:injected" }] });
        let err = check(&vtc, &vtc.did, &reply).await.unwrap_err();
        assert!(matches!(err, ReplyRefusal::BadProof(_)), "{err}");
    }

    #[tokio::test]
    async fn a_reply_signed_by_another_community_is_refused_without_resolving_it() {
        let vtc = FakeVtc::classical().await;
        let other = FakeVtc::classical_seeded(0x77).await;
        let forged = answer(&other).await;
        // The proof is genuine: it is just not the community's.
        check(&other, &other.did, &forged).await.unwrap();
        let err = check(&vtc, &vtc.did, &forged).await.unwrap_err();
        assert_eq!(
            err,
            ReplyRefusal::WrongSigner {
                signer: other.did.clone()
            }
        );
    }

    #[tokio::test]
    async fn a_set_with_one_member_by_another_did_is_refused() {
        let vtc = FakeVtc::hybrid().await;
        let mut reply = answer(&vtc).await;
        reply["proof"][1]["verificationMethod"] = json!("did:web:elsewhere.test#key-1");
        let err = check(&vtc, &vtc.did, &reply).await.unwrap_err();
        assert!(matches!(err, ReplyRefusal::WrongSigner { .. }), "{err}");
    }

    #[tokio::test]
    async fn an_unsigned_reply_is_refused() {
        let vtc = FakeVtc::classical().await;
        let bare = vtc.reply(TYPE, THREAD, json!({ "items": [] }));
        assert_eq!(
            check(&vtc, &vtc.did, &bare).await.unwrap_err(),
            ReplyRefusal::Unsigned
        );
        let mut null = bare.clone();
        null["proof"] = Value::Null;
        assert_eq!(
            check(&vtc, &vtc.did, &null).await.unwrap_err(),
            ReplyRefusal::Unsigned
        );
        let mut empty = bare;
        empty["proof"] = json!([]);
        assert_eq!(
            check(&vtc, &vtc.did, &empty).await.unwrap_err(),
            ReplyRefusal::Malformed
        );
    }

    #[tokio::test]
    async fn an_answer_to_another_request_is_refused() {
        let vtc = FakeVtc::classical().await;
        // A genuine, signed answer, to an earlier request.
        let earlier = vtc
            .answer(
                TYPE,
                "urn:uuid:99999999-2222-4333-8444-555555555555",
                json!({}),
            )
            .await;
        let err = check(&vtc, &vtc.did, &earlier).await.unwrap_err();
        assert!(matches!(err, ReplyRefusal::NotThisRequest { .. }), "{err}");
        // And one that names no request at all.
        let mut unthreaded = vtc.reply(TYPE, THREAD, json!({}));
        unthreaded.as_object_mut().unwrap().remove("threadId");
        let unthreaded = vtc.sign(unthreaded).await;
        assert_eq!(
            check(&vtc, &vtc.did, &unthreaded).await.unwrap_err(),
            ReplyRefusal::NotThisRequest {
                expected: THREAD.into(),
                got: None
            }
        );
    }

    #[tokio::test]
    async fn a_tampered_ml_dsa_member_refuses_the_set() {
        let vtc = FakeVtc::hybrid().await;
        let mut reply = answer(&vtc).await;
        corrupt(&mut reply["proof"][1]);
        let err = check(&vtc, &vtc.did, &reply).await.unwrap_err();
        // A failed check against a cached document is retried against a fresh
        // one, which this community's seeded document cannot give: either way
        // the set is refused and nothing is believed.
        assert!(
            matches!(
                err,
                ReplyRefusal::BadProof(_) | ReplyRefusal::KeyUnavailable(_)
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_tampered_ed25519_member_of_a_set_refuses_the_set() {
        let vtc = FakeVtc::hybrid().await;
        let mut reply = answer(&vtc).await;
        corrupt(&mut reply["proof"][0]);
        assert!(check(&vtc, &vtc.did, &reply).await.is_err());
    }

    #[tokio::test]
    async fn a_suite_a_reply_is_not_accepted_under_is_refused() {
        let vtc = FakeVtc::classical().await;
        let mut other_suite = answer(&vtc).await;
        other_suite["proof"]["cryptosuite"] = json!("ecdsa-jcs-2019");
        assert_eq!(
            check(&vtc, &vtc.did, &other_suite).await.unwrap_err(),
            ReplyRefusal::UnsupportedSuite("ecdsa-jcs-2019".into())
        );
        // One unreadable member refuses a set; it is not set aside.
        let hybrid = FakeVtc::hybrid().await;
        let mut set = answer(&hybrid).await;
        set["proof"][1]["cryptosuite"] = json!("made-up-2099");
        assert_eq!(
            check(&hybrid, &hybrid.did, &set).await.unwrap_err(),
            ReplyRefusal::UnsupportedSuite("made-up-2099".into())
        );
    }

    #[tokio::test]
    async fn a_proof_made_for_another_relationship_is_refused() {
        let vtc = FakeVtc::classical().await;
        let attested = vtc
            .sign_for(vtc.reply(TYPE, THREAD, json!({})), "assertionMethod")
            .await;
        assert_eq!(
            check(&vtc, &vtc.did, &attested).await.unwrap_err(),
            ReplyRefusal::WrongPurpose("assertionMethod".into())
        );
    }

    #[tokio::test]
    async fn a_body_that_is_not_a_document_is_refused() {
        let vtc = FakeVtc::classical().await;
        assert_eq!(
            check(&vtc, &vtc.did, &json!(["not", "a", "document"]))
                .await
                .unwrap_err(),
            ReplyRefusal::NotADocument
        );
    }

    /// A level-2 community's replies: signed by the `operational` key.
    #[tokio::test]
    async fn a_level_2_reply_by_the_operational_key_is_accepted() {
        let vtc = FakeVtc::level_2().await;
        check(&vtc, &vtc.did, &answer(&vtc).await).await.unwrap();
    }

    /// The natural attack: the attestation key signs a reply. In a document
    /// that conforms it is listed under `assertionMethod` only, so the
    /// relationship check already refuses it; either way nothing is believed.
    #[tokio::test]
    async fn a_level_2_reply_by_the_attestation_key_is_refused() {
        let vtc = FakeVtc::level_2().await;
        let forged = vtc
            .sign_as_attestation(vtc.reply(TYPE, THREAD, json!({})), "authentication")
            .await;
        assert!(check(&vtc, &vtc.did, &forged).await.is_err());
    }

    /// A document that also lists the attestation key under `authentication`
    /// (against VTI-KEY-091) makes the proof resolve; the role check is what
    /// refuses it, with the typed error and the method named.
    #[tokio::test]
    async fn an_attestation_key_listed_under_authentication_is_refused_by_role() {
        let vtc = FakeVtc::level_2_shaped(Level2Document::AttestationAuthenticates).await;
        let forged = vtc
            .sign_as_attestation(vtc.reply(TYPE, THREAD, json!({})), "authentication")
            .await;
        let err = check(&vtc, &vtc.did, &forged).await.unwrap_err();
        assert_eq!(
            err,
            ReplyRefusal::NotOperational {
                method: vtc.attestation_method().unwrap().to_string()
            }
        );
        // The operational key of the same document still answers.
        check(&vtc, &vtc.did, &answer(&vtc).await).await.unwrap();
    }

    /// A `did:scid` community at level 2 whose proof names its key with the
    /// `src` locator: the document lists the key without one, and it is the same
    /// key. Its attestation key is still refused.
    #[tokio::test]
    async fn a_level_2_did_scid_reply_may_carry_the_src_locator() {
        use vta_signing::{Signer as _, SigningSecret};
        let did = "did:scid:vh:1:QmScid";
        let secret = || SigningSecret::ed25519([0x61; 32]);
        let public = secret().public_key().to_multibase();
        for (role, other, answers) in [
            ("operational", "attestation", true),
            ("attestation", "operational", false),
        ] {
            let document = json!({
                "id": did,
                "verificationMethod": [{ "id": format!("{did}#k"), "type": "Multikey",
                    "controller": did, "publicKeyMultibase": public }],
                "authentication": [format!("{did}#k")],
                "keyAssurance": { "level": 2 },
                "keyRoles": { role: [format!("{did}#k")], other: [format!("{did}#other")] },
            });
            let method = format!("{did}?src=a.example#k");
            let vtc = FakeVtc::with_document(did, secret(), &method, document).await;
            let got = check(&vtc, did, &answer(&vtc).await).await;
            if answers {
                got.unwrap();
            } else {
                assert_eq!(got.unwrap_err(), ReplyRefusal::NotOperational { method });
            }
        }
    }

    /// A document that declares level 2 but binds no roles is judged by role
    /// (VTI-KEY-101): no key is bound to `operational`, so none may answer.
    #[tokio::test]
    async fn a_level_2_document_without_roles_answers_to_nobody() {
        let vtc = FakeVtc::level_2_shaped(Level2Document::NoRoles).await;
        let err = check(&vtc, &vtc.did, &answer(&vtc).await)
            .await
            .unwrap_err();
        assert!(matches!(err, ReplyRefusal::NotOperational { .. }), "{err}");
    }

    /// A level-1 community has no roles to judge: a key it lists under
    /// `authentication` answers, whatever it is called.
    #[tokio::test]
    async fn a_level_1_reply_is_judged_by_relationship_alone() {
        let published = FakeVtc::published("did:web:level-1.test").await;
        check(&published, &published.did, &answer(&published).await)
            .await
            .unwrap();
        let key_only = FakeVtc::classical().await;
        check(&key_only, &key_only.did, &answer(&key_only).await)
            .await
            .unwrap();
    }
}
