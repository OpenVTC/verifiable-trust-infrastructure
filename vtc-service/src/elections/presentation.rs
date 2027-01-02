//! A membership presentation carried by a ticket claim (`vtc/elections/tickets/issue/0.3`) or a
//! read (`vtc/elections/show/0.6`), checked **before** the election it names is looked up and
//! without reference to it (VTI-VOT-018, VTI-VOT-025; tickets/issue Conformance item 2).
//!
//! What this establishes needs nothing of any election: that the presentation is bound to the
//! request (`binding`), that its holder and the credential's subject are the request's signer
//! and that it carries one credential (`holder`), that the credential's issuer signed it
//! (`proof`), that it is within its validity period (`validity`), and that its status shows it
//! neither revoked nor suspended (`revoked`). Each check is **passed**, **failed** or, where it
//! needs something this community does not control — the holder's or issuer's DID document, a
//! status list — that cannot be obtained, **unknown**. The outcome is the first failed check in
//! that order; or, where none failed and one is unknown, [`Outcome::Indeterminate`]; or
//! [`Outcome::Passed`]. The caller answers an indeterminate outcome with the framework's
//! `indeterminate` whatever the election, and decides what a failed or passed one means only
//! after the lookup.
//!
//! The cryptography is the workspace's own: the Data Integrity proof set
//! ([`crate::credentials::proof_set`]), the issuer binding, the SD-JWT verifier
//! ([`crate::credentials::verify_presentation_with_anchors`]) and the status-list fetcher of
//! the join path. A credential this community issued has its status read from its own status
//! list, never fetched (tickets/issue item 6.2).
//!
//! Nothing of the presentation is kept: the caller holds the [`Outcome`] while it decides, and
//! the issuance record (or nothing at all) is what survives (VTI-CRD-042).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use affinidi_data_integrity::{DataIntegrityError, ResolvedKey};
use serde_json::{Value, json};
use vta_sdk::trust_task_proof::is_unretrievable;
use vti_common::auth::{ProofPurpose, PurposeVmResolver};

use crate::ceremony::CredentialStatus;
use crate::credentials::exchange::PresentationRefusal;
use crate::credentials::proof_set;
use crate::credentials::vm_resolver::DidVmResolver;
use crate::server::AppState;

/// A check a presentation can fail, in the order they are made (tickets/issue item 2), named as
/// `membershipNotProven`'s `details.reason` names them — `revoked` is answered
/// `membershipRevoked` instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Binding,
    Holder,
    Proof,
    Validity,
    Revoked,
}

impl Check {
    /// `details.reason`.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Check::Binding => "binding",
            Check::Holder => "holder",
            Check::Proof => "proof",
            Check::Validity => "validity",
            Check::Revoked => "revoked",
        }
    }
}

/// What a presentation came to, before any election is looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Every check passed.
    Passed(Presented),
    /// `check` failed, the first in order. `issuer` is the credential's stated issuer where the
    /// presentation got far enough to name one, for the item a claim checks it at.
    Failed {
        check: Check,
        issuer: Option<String>,
    },
    /// None failed, and one needs a reference that could not be obtained: `reference` is its
    /// kind — `didDocument` or `statusList` — and all the answer may say (SPEC §8.3).
    Indeterminate { reference: &'static str },
}

impl Outcome {
    /// The credential's issuer, where the presentation named one.
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        match self {
            Outcome::Passed(p) => Some(&p.issuer),
            Outcome::Failed { issuer, .. } => issuer.as_deref(),
            Outcome::Indeterminate { .. } => None,
        }
    }
}

/// The one credential a presentation that passed carried: who issued it, and whom it is about.
/// Neither the presentation nor any other claim of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    pub issuer: String,
    pub subject: String,
}

/// One check's result while the checks are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Pass,
    Fail,
    Unknown(&'static str),
}

/// A [`PurposeVmResolver`] that notes whether a refusal was the DID document being out of reach
/// rather than the key being wrong: a key the document does not list, or lists for another
/// purpose, is a failed check; a document that cannot be obtained is an unknown one.
struct Noting<'a> {
    inner: DidVmResolver,
    state: &'a AppState,
    unobtainable: AtomicBool,
}

impl<'a> Noting<'a> {
    fn new(state: &'a AppState) -> Self {
        Self {
            inner: DidVmResolver::new(state.did_resolver.clone()),
            state,
            unobtainable: AtomicBool::new(false),
        }
    }

    /// Note the refusal `e` about `did`. One that says the document was not read is taken at
    /// its word: a second look can find an older copy, or a host that answers by now, and
    /// neither means that the key was checked.
    async fn note(&self, e: &DataIntegrityError, did: &str) {
        if is_unretrievable(e) || !obtainable(self.state, did).await {
            self.unobtainable.store(true, Ordering::SeqCst);
        }
    }

    fn unobtainable(&self) -> bool {
        self.unobtainable.load(Ordering::SeqCst)
    }
}

/// Whether `did`'s document can be obtained now. A `did:key` is its own document.
async fn obtainable(state: &AppState, did: &str) -> bool {
    if did.starts_with("did:key:") {
        return true;
    }
    match &state.did_resolver {
        Some(r) => r.resolve(did).await.is_ok(),
        None => false,
    }
}

#[async_trait::async_trait]
impl PurposeVmResolver for Noting<'_> {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        let out = self.inner.resolve_vm_for_purpose(vm, purpose).await;
        if let Err(e) = &out {
            self.note(e, vm.split('#').next().unwrap_or(vm)).await;
        }
        out
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<
        Vec<affinidi_secrets_resolver::secrets::KeyType>,
        affinidi_data_integrity::DataIntegrityError,
    > {
        let out = self.inner.published_key_types(did, purpose).await;
        if let Err(e) = &out {
            self.note(e, did).await;
        }
        out
    }

    async fn refresh_document(&self, did: &str) -> bool {
        self.inner.refresh_document(did).await
    }

    fn can_refresh(&self) -> bool {
        self.inner.can_refresh()
    }
}

/// `did` without its fragment.
fn base_did(did: &str) -> &str {
    did.split('#').next().unwrap_or(did)
}

/// Check `presentation` for a request whose `id` is `document_id`, signed by `signer`, to the
/// community `community` (tickets/issue/0.3 Conformance item 2; show/0.6 item 8.2).
pub async fn check(
    state: &AppState,
    presentation: &Value,
    document_id: &str,
    community: &str,
    signer: &str,
    now: SystemTime,
) -> Outcome {
    match presentation {
        Value::Object(_) => {
            check_di(state, presentation, document_id, community, signer, now).await
        }
        Value::String(compact) => {
            check_sd_jwt(state, compact, document_id, community, signer, now).await
        }
        _ => Outcome::Failed {
            check: Check::Binding,
            issuer: None,
        },
    }
}

/// The first failed step, else the first unknown, else passed.
fn conclude(steps: &[(Check, Step)], issuer: Option<String>, subject: String) -> Outcome {
    if let Some((check, _)) = steps.iter().find(|(_, s)| *s == Step::Fail) {
        return Outcome::Failed {
            check: *check,
            issuer,
        };
    }
    if let Some(reference) = steps.iter().find_map(|(_, s)| match s {
        Step::Unknown(r) => Some(*r),
        _ => None,
    }) {
        return Outcome::Indeterminate { reference };
    }
    match issuer {
        Some(issuer) => Outcome::Passed(Presented { issuer, subject }),
        // Unreachable: a presentation that named no issuer failed `holder` or `proof`.
        None => Outcome::Failed {
            check: Check::Proof,
            issuer: None,
        },
    }
}

/// A W3C Data Integrity presentation (`present_di_vc`'s shape).
async fn check_di(
    state: &AppState,
    vp: &Value,
    document_id: &str,
    community: &str,
    signer: &str,
    now: SystemTime,
) -> Outcome {
    let mut steps: Vec<(Check, Step)> = Vec::with_capacity(5);
    let resolver = Noting::new(state);

    // binding: the holder proof verifies, as `authentication`, over the presentation with its
    // `nonce` this document's `id` and its `domain` this community; a proof that also states
    // `challenge` or `domain` states the same.
    let mut holder: Option<String> = None;
    let binding = 'b: {
        if vp.get("nonce").and_then(Value::as_str) != Some(document_id)
            || vp.get("domain").and_then(Value::as_str) != Some(community)
            || !crate::directory::present::proof_options_agree(vp, document_id, community)
        {
            break 'b Step::Fail;
        }
        let Some(proof_value) = vp.get("proof") else {
            break 'b Step::Fail;
        };
        let Ok(proofs) = proof_set::proof_set(proof_value) else {
            break 'b Step::Fail;
        };
        if proofs.iter().any(|p| p.proof_purpose != "authentication")
            || proof_set::one_signer(&proofs).is_err()
        {
            break 'b Step::Fail;
        }
        let mut unsigned = vp.clone();
        if let Some(o) = unsigned.as_object_mut() {
            o.remove("proof");
        }
        let mut outcomes = Vec::with_capacity(proofs.len());
        for p in &proofs {
            let did = proof_set::proof_signer_did(p).to_string();
            let r =
                proof_set::verify_one(p, &unsigned, &resolver, ProofPurpose::Authentication).await;
            outcomes.push((did, r));
        }
        match proof_set::accept_all(&outcomes) {
            Ok(did) => {
                holder = Some(did);
                Step::Pass
            }
            Err(_) if resolver.unobtainable() => Step::Unknown("didDocument"),
            Err(_) => Step::Fail,
        }
    };
    steps.push((Check::Binding, binding));

    // holder: the proven holder is the signer, the presentation names no other, and it carries
    // one credential, about the signer.
    let vcs = vp
        .get("verifiableCredential")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let vc = vcs.first().cloned().unwrap_or(Value::Null);
    let subject = vc["credentialSubject"]["id"]
        .as_str()
        .map(|s| base_did(s).to_string())
        .unwrap_or_default();
    let named_holder = vp
        .get("holder")
        .map(|h| h.as_str().or_else(|| h.get("id").and_then(Value::as_str)));
    let holder_step = if vcs.len() != 1
        || subject != signer
        || named_holder.is_some_and(|h| h != Some(signer))
        || holder.as_deref().is_some_and(|h| h != signer)
    {
        Step::Fail
    } else if holder.is_none() {
        // The holder proof did not verify, so who holds it is not known; `binding` says why.
        binding
    } else {
        Step::Pass
    };
    steps.push((Check::Holder, holder_step));

    // proof: the issuer's proof, by a key its DID document gives `assertionMethod`, bound to the
    // credential's `issuer`.
    let issuer = vc
        .get("issuer")
        .and_then(|i| match i {
            Value::String(s) => Some(s.clone()),
            Value::Object(o) => o.get("id").and_then(Value::as_str).map(str::to_string),
            _ => None,
        })
        .filter(|i| i.starts_with("did:"));
    let proof = match &issuer {
        None => Step::Fail,
        Some(iss) => issuer_proof(&vc, iss, &resolver).await,
    };
    steps.push((Check::Proof, proof));

    // validity: the credential's window includes now.
    let validity =
        match crate::credentials::ingress::check_validity_window(&vc, now, "membership credential")
        {
            Ok(()) if vc.is_object() => Step::Pass,
            _ => Step::Fail,
        };
    steps.push((Check::Validity, validity));

    // revoked: its status, where it carries one.
    let revoked = status(state, vc.get("credentialStatus"), issuer.as_deref()).await;
    steps.push((Check::Revoked, revoked));

    conclude(&steps, issuer, subject)
}

/// The issuer's proof set on `vc`, through the VTC's one `assertionMethod`
/// chokepoint: every proof bound to `issuer`, each valid under `assertionMethod`
/// over the proof-stripped credential, and none stripped from a hybrid issuer's
/// set (VTI-KEY-222). A refusal because the issuer's DID document could not be
/// obtained is unknown, not a failure.
async fn issuer_proof(vc: &Value, issuer: &str, resolver: &Noting<'_>) -> Step {
    match proof_set::verify_issued_set(vc, issuer, resolver).await {
        Ok(()) => Step::Pass,
        Err(proof_set::IssuedRefusal::NotVerified(_)) if resolver.unobtainable() => {
            Step::Unknown("didDocument")
        }
        Err(_) => Step::Fail,
    }
}

/// The `revoked` check: no status mechanism is checked by the validity period alone
/// (VTI-DIR-085); a status list of this community's own is read from its own record; any other
/// is fetched, and one that cannot be read is unknown.
async fn status(state: &AppState, entry: Option<&Value>, issuer: Option<&str>) -> Step {
    let Some(entry) = entry else {
        return Step::Pass;
    };
    if let Some(own) = own_status(state, entry).await {
        return if own { Step::Fail } else { Step::Pass };
    }
    let fetcher = crate::join::ops::present::credential_status_fetcher(state);
    match crate::join::ops::present::resolve_presented_status(Some(entry), issuer, &fetcher).await {
        CredentialStatus::Valid => Step::Pass,
        CredentialStatus::Revoked | CredentialStatus::Suspended => Step::Fail,
        CredentialStatus::Unknown => Step::Unknown("statusList"),
    }
}

/// Whether a `BitstringStatusListEntry` names a slot set in one of this community's own lists:
/// `None` when the entry names a list that is not this community's.
async fn own_status(state: &AppState, entry: &Value) -> Option<bool> {
    let url = entry.get("statusListCredential")?.as_str()?;
    let index: usize = match entry.get("statusListIndex")? {
        Value::String(s) => s.parse().ok()?,
        Value::Number(n) => usize::try_from(n.as_u64()?).ok()?,
        _ => return None,
    };
    let rows = crate::status_list::list_states(&state.status_lists_ks)
        .await
        .ok()?;
    let row = rows.iter().find(|r| r.list_credential_id == url)?;
    Some(row.is_set(index))
}

/// The payload of a compact JWT segment, read without verifying it — only to compare its
/// binding claims before the verifier checks the signature over them.
fn jwt_payload(jwt: &str) -> Option<Value> {
    use base64::Engine as _;
    let payload = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// A compact SD-JWT presentation with its key-binding JWT.
///
/// The SD-JWT verifier checks the issuer's signature, the key binding and the credential's
/// window together, so of `proof` and `validity` it can say only that one failed: a refusal it
/// makes is reported as `proof`. The key-binding JWT's `nonce` and `aud` are compared first, so
/// a presentation bound to another request is reported as `binding`.
async fn check_sd_jwt(
    state: &AppState,
    compact: &str,
    document_id: &str,
    community: &str,
    signer: &str,
    now: SystemTime,
) -> Outcome {
    let mut steps: Vec<(Check, Step)> = Vec::with_capacity(5);
    let kb = compact.rsplit('~').next().filter(|s| !s.is_empty());
    let kb_claims = kb.and_then(jwt_payload);
    let bound = kb_claims.as_ref().is_some_and(|c| {
        c.get("nonce").and_then(Value::as_str) == Some(document_id)
            && c.get("aud").and_then(Value::as_str) == Some(community)
    });
    let issuer_claims = compact.split('~').next().and_then(jwt_payload);
    let issuer = issuer_claims
        .as_ref()
        .and_then(|c| c.get("iss"))
        .and_then(Value::as_str)
        .filter(|i| i.starts_with("did:"))
        .map(str::to_string);

    let verified = if bound {
        crate::credentials::exchange::verify_presentation_or_refusal(
            &json!(compact),
            community,
            document_id,
            state.did_resolver.as_ref(),
            &state.x509_trust_anchors,
            now,
        )
        .await
        .map_err(Some)
    } else {
        Err(None)
    };
    let issuer_reachable = match (&verified, &issuer) {
        (Err(Some(PresentationRefusal::NotRetrieved(_))), _) => false,
        (Err(_), Some(i)) => obtainable(state, base_did(i)).await,
        _ => true,
    };
    let verified = verified.ok();
    let proof_or_unknown = |pass: bool| {
        if pass {
            Step::Pass
        } else if !issuer_reachable {
            Step::Unknown("didDocument")
        } else {
            Step::Fail
        }
    };

    steps.push((Check::Binding, if bound { Step::Pass } else { Step::Fail }));
    let (holder_step, subject) = match &verified {
        Some(v) => {
            let kid = crate::directory::present::kb_jwt_kid(compact);
            let is_signer = crate::directory::present::holder_is_member_now(
                state,
                &v.holder_did,
                kid.as_deref(),
                signer,
            )
            .await;
            let subject = v
                .claims
                .get("sub")
                .or_else(|| v.claims.get("id"))
                .and_then(Value::as_str)
                .map(|s| base_did(s).to_string());
            let about_signer = subject.as_deref().is_none_or(|s| s == signer);
            (
                match is_signer {
                    _ if !about_signer || !v.holder_bound => Step::Fail,
                    Ok(true) => Step::Pass,
                    Ok(false) => Step::Fail,
                    Err(_) => Step::Unknown("didDocument"),
                },
                signer.to_string(),
            )
        }
        // The verifier refused it, so who holds it is not proven; `proof` says why.
        None => (proof_or_unknown(false), signer.to_string()),
    };
    steps.push((Check::Holder, holder_step));
    steps.push((Check::Proof, proof_or_unknown(verified.is_some())));
    // Checked with the proof above (see the function's documentation).
    steps.push((
        Check::Validity,
        if verified.is_some() {
            Step::Pass
        } else {
            proof_or_unknown(false)
        },
    ));
    let revoked = match &verified {
        Some(v) => status(state, v.credential_status.as_ref(), issuer.as_deref()).await,
        None => Step::Pass,
    };
    steps.push((Check::Revoked, revoked));
    conclude(&steps, issuer, subject)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_failure_wins_and_an_unknown_only_without_one() {
        let iss = Some("did:example:i".to_string());
        let out = conclude(
            &[
                (Check::Binding, Step::Pass),
                (Check::Holder, Step::Pass),
                (Check::Proof, Step::Unknown("didDocument")),
                (Check::Validity, Step::Fail),
                (Check::Revoked, Step::Unknown("statusList")),
            ],
            iss.clone(),
            "did:example:s".into(),
        );
        assert_eq!(
            out,
            Outcome::Failed {
                check: Check::Validity,
                issuer: iss.clone()
            }
        );
        let out = conclude(
            &[
                (Check::Binding, Step::Pass),
                (Check::Revoked, Step::Unknown("statusList")),
            ],
            iss.clone(),
            "did:example:s".into(),
        );
        assert_eq!(
            out,
            Outcome::Indeterminate {
                reference: "statusList"
            }
        );
        let out = conclude(&[(Check::Binding, Step::Pass)], iss, "did:example:s".into());
        assert!(matches!(out, Outcome::Passed(p) if p.subject == "did:example:s"));
    }

    // ── A DID document that cannot be read now ──

    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    use affinidi_did_resolver_cache_sdk::{
        AsyncResolver, DIDCacheClient, MethodName, Resolution, ResolverError,
        config::DIDCacheConfigBuilder,
    };
    use affinidi_secrets_resolver::secrets::Secret;
    use affinidi_tdk::did_common::{DID, Document};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer as _, SigningKey};

    const COMMUNITY: &str = "did:web:community.example";
    const REQUEST: &str = "urn:uuid:request";

    /// A did:web host whose first `fails` reads fail.
    #[derive(Clone)]
    struct Host {
        fails: usize,
        reads: Arc<AtomicUsize>,
        document: Value,
    }

    impl AsyncResolver for Host {
        fn name(&self) -> &str {
            "test-host"
        }

        fn resolve<'a>(
            &'a self,
            _did: &'a DID,
        ) -> std::pin::Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
            Box::pin(async move {
                let read = self.reads.fetch_add(1, Ordering::SeqCst);
                Some(if read < self.fails {
                    Err(ResolverError::ResolutionFailed("no answer in time".into()))
                } else {
                    Ok(serde_json::from_value(self.document.clone()).unwrap())
                })
            })
        }
    }

    fn multikey(seed: u8) -> String {
        Secret::generate_ed25519(None, Some(&[seed; 32]))
            .get_public_keymultibase()
            .unwrap()
    }

    /// `did`'s document, whose one key is `seed`'s, at `#{key}`.
    fn document(did: &str, key: &str, seed: u8) -> Value {
        let id = format!("{did}#{key}");
        json!({
            "id": did,
            "verificationMethod": [{
                "id": id, "type": "Multikey", "controller": did,
                "publicKeyMultibase": multikey(seed),
            }],
            "assertionMethod": [id],
            "authentication": [id],
        })
    }

    /// A community that reads did:web from a host: its first `fails` reads fail, and then
    /// it serves `served`. `cached` is what the community has read before.
    async fn community(
        fails: usize,
        served: Value,
        cached: Option<Value>,
    ) -> crate::test_support::TestVtc {
        let mut vtc = crate::test_support::TestVtc::builder().build().await;
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        resolver.set_resolver(
            MethodName::Web,
            Box::new(Host {
                fails,
                reads: Arc::default(),
                document: served,
            }),
        );
        if let Some(cached) = cached {
            let document: Document = serde_json::from_value(cached.clone()).unwrap();
            resolver
                .add_did_document(cached["id"].as_str().unwrap(), document)
                .await;
        }
        vtc.state.did_resolver = Some(resolver);
        vtc
    }

    async fn sign(doc: &Value, vm: &str, seed: u8, purpose: &str) -> Value {
        let secret = Secret::generate_ed25519(Some(vm), Some(&[seed; 32]));
        let options = SignOptions::new().with_proof_purpose(purpose);
        let proof = DataIntegrityProof::sign(doc, &secret, options)
            .await
            .unwrap();
        let mut signed = doc.clone();
        signed["proof"] = serde_json::to_value(proof).unwrap();
        signed
    }

    /// A did:key member, and its W3C presentation of a credential that `issuer` signed
    /// with `#key-1` (seed 1).
    async fn di_presentation(issuer: &str) -> (String, Value) {
        let key = multikey(7);
        let member = format!("did:key:{key}");
        let vc = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": issuer,
            "validFrom": "2020-01-01T00:00:00Z",
            "credentialSubject": { "id": member },
        });
        let vc = sign(&vc, &format!("{issuer}#key-1"), 1, "assertionMethod").await;
        let vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": member,
            "nonce": REQUEST,
            "domain": COMMUNITY,
            "verifiableCredential": [vc],
        });
        let vp = sign(&vp, &format!("{member}#{key}"), 7, "authentication").await;
        (member, vp)
    }

    struct JwtKey {
        seed: u8,
        kid: String,
    }

    impl affinidi_sd_jwt::signer::JwtSigner for JwtKey {
        fn algorithm(&self) -> &str {
            "EdDSA"
        }
        fn key_id(&self) -> Option<&str> {
            Some(&self.kid)
        }
        fn sign_jwt(
            &self,
            header: &Value,
            payload: &Value,
        ) -> Result<String, affinidi_sd_jwt::error::SdJwtError> {
            let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
            // A key-binding JWT is not given the key's id by the library.
            let mut header = header.clone();
            header["kid"] = json!(self.kid);
            let input = format!("{}.{}", part(&header), part(payload));
            let signature = SigningKey::from_bytes(&[self.seed; 32]).sign(input.as_bytes());
            let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
            Ok(format!("{input}.{signature}"))
        }
    }

    /// The SD-JWT presentation by `member` of a credential of `issuer`; each signs with
    /// the key named.
    fn sd_jwt_presentation(issuer: (&str, JwtKey), member: (&str, JwtKey)) -> Value {
        use affinidi_sd_jwt::holder::{KbJwtInput, present, select_disclosures};
        let hasher = affinidi_sd_jwt::hasher::Sha256Hasher;
        let iat = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        let claims = json!({
            "iss": issuer.0, "sub": member.0, "vct": "membership",
            "iat": iat, "exp": iat + 600, "level": "gold",
        });
        let public = SigningKey::from_bytes(&[member.1.seed; 32]).verifying_key();
        let jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(public.as_bytes()),
        });
        let frame = json!({ "_sd": ["level"] });
        let credential =
            affinidi_sd_jwt::issuer::issue(&claims, &frame, &issuer.1, &hasher, Some(&jwk))
                .unwrap();
        let shown = select_disclosures(&credential, &["level"]);
        let binding = KbJwtInput {
            audience: COMMUNITY,
            nonce: REQUEST,
            signer: &member.1,
            iat,
        };
        json!(
            present(&credential, &shown, Some(&binding), &hasher)
                .unwrap()
                .serialize()
        )
    }

    /// Both forms of a did:key member's presentation of a credential that `issuer` signed
    /// with its `#key-1`.
    async fn both_forms(issuer: &str) -> (String, [Value; 2]) {
        let (member, di) = di_presentation(issuer).await;
        let issuer_key = JwtKey {
            seed: 1,
            kid: format!("{issuer}#key-1"),
        };
        let member_key = JwtKey {
            seed: 7,
            kid: format!("{member}#{}", multikey(7)),
        };
        let sd_jwt = sd_jwt_presentation((issuer, issuer_key), (&member, member_key));
        (member, [di, sd_jwt])
    }

    const NOT_READ: Outcome = Outcome::Indeterminate {
        reference: "didDocument",
    };

    /// The issuer signs with a new key. The copy read before does not list it, and the
    /// issuer's host does not answer: that is no answer about the key.
    #[tokio::test]
    async fn an_older_copy_does_not_decide_while_the_host_is_down() {
        let mut outs = Vec::new();
        for (i, form) in ["di", "sd-jwt"].into_iter().enumerate() {
            let issuer = format!("did:web:{form}.older.example");
            let (member, forms) = both_forms(&issuer).await;
            let older = document(&issuer, "key-0", 2);
            let vtc = community(usize::MAX, json!({}), Some(older)).await;
            outs.push(
                check(
                    &vtc.state,
                    &forms[i],
                    REQUEST,
                    COMMUNITY,
                    &member,
                    SystemTime::now(),
                )
                .await,
            );
        }
        assert_eq!(outs, [NOT_READ, NOT_READ]);
    }

    /// The issuer's host answers the second read, not the first. The key was not checked.
    #[tokio::test]
    async fn a_host_that_answers_late_does_not_make_the_key_wrong() {
        let mut outs = Vec::new();
        for (i, form) in ["di", "sd-jwt"].into_iter().enumerate() {
            let issuer = format!("did:web:{form}.late.example");
            let (member, forms) = both_forms(&issuer).await;
            let vtc = community(1, document(&issuer, "key-1", 1), None).await;
            let check = || {
                check(
                    &vtc.state,
                    &forms[i],
                    REQUEST,
                    COMMUNITY,
                    &member,
                    SystemTime::now(),
                )
            };
            outs.push(check().await);
            let again = check().await;
            assert!(matches!(again, Outcome::Passed(_)), "{form}: {again:?}");
        }
        assert_eq!(outs, [NOT_READ, NOT_READ]);
    }

    /// A host that answers with a document that does not list the key has answered.
    #[tokio::test]
    async fn a_key_the_issuer_does_not_list_stays_a_failure() {
        for (i, form) in ["di", "sd-jwt"].into_iter().enumerate() {
            let issuer = format!("did:web:{form}.unlisted.example");
            let (member, forms) = both_forms(&issuer).await;
            let vtc = community(0, document(&issuer, "key-0", 2), None).await;
            let out = check(
                &vtc.state,
                &forms[i],
                REQUEST,
                COMMUNITY,
                &member,
                SystemTime::now(),
            )
            .await;
            assert!(matches!(out, Outcome::Failed { .. }), "{form}: {out:?}");
        }
    }

    /// An SD-JWT is held by a key of the member's own document. While that cannot be
    /// read, it is not known whose key it is.
    #[tokio::test]
    async fn a_member_whose_document_is_not_read_is_not_refused_as_another() {
        let member = "did:web:member.example";
        let issuer = format!("did:key:{}", multikey(1));
        let forms = sd_jwt_presentation(
            (
                &issuer,
                JwtKey {
                    seed: 1,
                    kid: format!("{issuer}#{}", multikey(1)),
                },
            ),
            (
                member,
                JwtKey {
                    seed: 7,
                    kid: format!("{member}#key-1"),
                },
            ),
        );
        let vtc = community(1, document(member, "key-1", 7), None).await;
        let check = || {
            check(
                &vtc.state,
                &forms,
                REQUEST,
                COMMUNITY,
                member,
                SystemTime::now(),
            )
        };
        assert_eq!(check().await, NOT_READ);
        assert!(matches!(check().await, Outcome::Passed(_)));

        let vtc = community(0, document(member, "key-1", 8), None).await;
        let out = super::check(
            &vtc.state,
            &forms,
            REQUEST,
            COMMUNITY,
            member,
            SystemTime::now(),
        )
        .await;
        assert!(
            matches!(
                out,
                Outcome::Failed {
                    check: Check::Holder,
                    ..
                }
            ),
            "{out:?}"
        );
    }
}
