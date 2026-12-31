//! `vault/sign-trust-task/0.4` item 7a: an approval is signed only on the
//! principal's user verification for that envelope (VTI-KEY-089).
//!
//! An approval by an identity at key level 2 or 3 is signed with its
//! `operational` key, for `authentication` (`auth/oob/grant/0.5`,
//! `auth/step-up/approve-response/0.8`, `task-consent/decision/0.3`). A
//! receiver cannot tell that signature from any other operational document,
//! so the only thing standing between a consumer holding `SignTrustTask` and
//! the principal's approval is this gate: the vault signs such an envelope
//! only with `userVerification` the human gave for exactly that envelope.
//!
//! # What it covers (item 7a)
//!
//! A `https://trusttasks.org` Type URI, bare or `#request`, whose slug is
//! `auth/oob/grant`, `auth/step-up/approve-response` or `task-consent/decision`
//! (the rows of [`crate::operations::signing_classification::REGISTRY`] that
//! name a declining value) — in any version, an unknown one included, so it fails closed
//! ([`declining_value`]). For these types, and only these, the vault reads
//! `payload.decision`; unless it is exactly the task's declining value
//! (`decline`, `denied`, `deny`) the envelope needs user verification
//! ([`requirement`]).
//!
//! For the versions item 9 lists (signed for `assertionMethod`, and so only for
//! a principal whose keys are not separated by role) the form is the
//! maintainer's policy, as under 0.3 — the wallet sign-in gate
//! ([`super::oob_sign_in`]) for a grant. For every other version the form is
//! closed, and this module is it.
//!
//! # Form 1 — a user-verification decision ([`verify`])
//!
//! A signed `task-consent/decision` (0.2 or 0.3) whose `decision` is
//! `approve`, addressed to this VTA, fresh, with an `id` never accepted before,
//! whose `challenge` and `payloadDigest` are both the envelope's digest
//! ([`envelope_digest`], compared as decoded multihashes), proved by:
//!
//! - the user-verification key enrolled for the **requesting device** (a
//!   `hardwareKey` or `prfSealedKey`), with no evidence; or
//! - the requesting device's own key, with `evidence`:
//!   - `webauthn`: an assertion with the user-verified flag by the passkey
//!     enrolled for the device, over the UTF-8 bytes of the challenge;
//!   - `pin`: a proof over the decision/0.3 PIN message, checked against the
//!     verifier enrolled for the device, last, under the persisted guess limit
//!     ([`crate::operations::uv_pin`]) — and only where that verifier is
//!     encrypted at rest;
//!   - `approverSigned`: refused by policy (`userVerificationFactorRefused`):
//!     this VTA enrols no step-up approvers to a principal, so it holds no
//!     approver a statement could be checked against.
//!
//! # Form 2 — a remote approval
//!
//! `{ "remote": true }` is refused by policy (`userVerificationFactorRefused`)
//! until the remote-approval leg is served (the request to the approver device
//! with effects derived from the envelope, the match code, the
//! requesting-device binding and the pending bound).
//!
//! # Single use
//!
//! Verifying spends nothing. [`spend`] records the decision `id` as spent, in
//! one conditional write, after the signature is made and before it is
//! released: a refusal anywhere before leaves the decision usable, and a
//! signature whose spend loses a race is withheld (R2.1).
//!
//! # What is never kept
//!
//! A `pin` proof is checked and dropped: nothing here stores, logs, audits or
//! returns it, the decision that carried it, or the verifier. The spent record
//! holds the decision's `id`, its kind, its signer and the digest.

use std::time::SystemTime;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use trust_tasks_rs::TypeUri;
use vta_sdk::protocols::backup_management::chunked::{
    sha256_digest_multibase, sha256_from_digest_multibase,
};
use vta_sdk::protocols::device_management::UvKeyMaterial;
use vti_common::acl::{UvKey, get_acl_entry};
use vti_common::error::AppError;
use vti_specs::task_consent::decision::v0_2 as decision_v0_2;
use vti_specs::task_consent::decision::v0_3 as decision_v0_3;

use crate::store::KeyspaceHandle;

/// `vault/sign-trust-task/0.4`.
pub const SIGN_TRUST_TASK_0_4: &str = "https://trusttasks.org/spec/vault/sign-trust-task/0.4";

/// The decision slug a form-1 user verification is a document of.
const DECISION_SLUG: &str = "task-consent/decision";

/// How far a decision's `issuedAt` may be from now, either way: the
/// acceptance window (SPEC §7.2 item 13) the sign-in gate also uses.
pub const MAX_SKEW_SECS: i64 = super::oob_sign_in::MAX_SKEW_SECS;

/// Key prefix, in the task-consent keyspace, of the record that a decision
/// `id` was spent on a signature. Distinct from that keyspace's `pending:`,
/// `grant:`, `wire:`, `oob-grant:` and `signing-key-authorization:` rows.
const SPENT_PREFIX: &str = "uv-decision:";

fn spent_key(decision_id: &str) -> String {
    format!(
        "{SPENT_PREFIX}{}",
        hex::encode(Sha256::digest(decision_id.as_bytes()))
    )
}

/// The declining `decision` value of `type_uri` when item 7a covers it: a
/// registry Type URI, bare or `#request`, of a covered slug, in any version.
/// `None` for every other type — a `#response`, another slug, a private
/// registry's reuse of a covered slug.
#[must_use]
pub fn declining_value(type_uri: &TypeUri) -> Option<&'static str> {
    if type_uri.is_response() {
        return None;
    }
    let on_registry = TypeUri::canonical(type_uri.slug(), type_uri.major(), type_uri.minor())
        .is_ok_and(|canonical| canonical == type_uri.bare());
    if !on_registry {
        return None;
    }
    // The slugs item 7a covers, each with its declining `decision` value, come
    // from the one signing classification, which the general signing doors
    // read too.
    crate::operations::signing_classification::class_of_slug(type_uri.slug())
        .and_then(|class| class.item_7a_declining())
}

/// What item 7a asks of an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Requirement {
    /// Not a type item 7a covers.
    NotCovered,
    /// A covered type whose `payload.decision` is exactly its declining value:
    /// signed without user verification.
    Declines,
    /// A covered type that does not decline — a missing or unrecognised
    /// `decision` included: signed only on the principal's user verification.
    Needed,
}

/// Item 7a's requirement for `envelope`, read from its `type` and, for a
/// covered type only, its `payload.decision`.
#[must_use]
pub fn requirement(envelope: &Value) -> Requirement {
    let Some(declining) = envelope
        .get("type")
        .and_then(Value::as_str)
        .and_then(|t| t.parse::<TypeUri>().ok())
        .as_ref()
        .and_then(declining_value)
    else {
        return Requirement::NotCovered;
    };
    let decision = envelope
        .get("payload")
        .and_then(|p| p.get("decision"))
        .and_then(Value::as_str);
    if decision == Some(declining) {
        Requirement::Declines
    } else {
        Requirement::Needed
    }
}

/// The envelope's digest: SHA-256 over the RFC 8785 form of
/// `unsignedEnvelope` exactly as received (item 7a).
pub fn envelope_digest(unsigned_envelope: &Value) -> Result<[u8; 32], AppError> {
    let canonical = serde_json_canonicalizer::to_string(unsigned_envelope)
        .map_err(|e| AppError::Internal(format!("envelope JCS canonicalization failed: {e}")))?;
    Ok(Sha256::digest(canonical.as_bytes()).into())
}

/// Why item 7a refused. Each is `vault/sign-trust-task:notSignable` with the
/// `details.reason` it names ([`Self::reason`]).
#[derive(Debug)]
#[non_exhaustive]
pub enum UvRefusal {
    /// No `userVerification` was carried.
    Required,
    /// One was carried and is not valid. The text names the rule, never key
    /// material.
    Invalid(String),
    /// A wrong PIN: `attemptsRemaining` before the lock, and `lockedUntil`
    /// (unix seconds) when this proof imposed one.
    WrongPin {
        attempts_remaining: u32,
        locked_until: Option<i64>,
    },
    /// [`Self::WrongPin`], for a PIN that may have been set with browser plugin
    /// 0.2.0 and could not be converted
    /// ([`crate::operations::uv_pin::convert_old_pins`]): the same reason and
    /// details, and a message that says what to do.
    WrongOldPin {
        attempts_remaining: u32,
        locked_until: Option<i64>,
    },
    /// The decision has already been spent on a signature.
    Spent,
    /// A remote approval was declined.
    Declined,
    /// The PIN is locked until this unix second; the proof was not checked.
    Locked { locked_until: i64 },
    /// This VTA refuses the factor by policy.
    FactorRefused(String),
    /// Storage or configuration failure.
    App(AppError),
}

impl From<AppError> for UvRefusal {
    fn from(e: AppError) -> Self {
        UvRefusal::App(e)
    }
}

fn rfc3339(unix: i64) -> Option<String> {
    crate::clock::from_unix_secs(unix).map(crate::clock::rfc3339_secs)
}

impl UvRefusal {
    /// The `details.reason` of the `notSignable` refusal.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            UvRefusal::Required => "userVerificationRequired",
            UvRefusal::Invalid(_)
            | UvRefusal::WrongPin { .. }
            | UvRefusal::WrongOldPin { .. }
            | UvRefusal::App(_) => "userVerificationInvalid",
            UvRefusal::Spent => "userVerificationSpent",
            UvRefusal::Declined => "userVerificationDeclined",
            UvRefusal::Locked { .. } => "userVerificationLocked",
            UvRefusal::FactorRefused(_) => "userVerificationFactorRefused",
        }
    }

    /// The refusal's human text.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            UvRefusal::Required => "this envelope is an approval: it is signed only with the \
                 principal's user verification for it, carried in userVerification \
                 (vault/sign-trust-task/0.4 item 7a, VTI-KEY-089)"
                .into(),
            UvRefusal::Invalid(why) => format!("the user verification is not valid: {why}"),
            UvRefusal::WrongPin {
                attempts_remaining, ..
            } => format!("the PIN is wrong; {attempts_remaining} attempt(s) left before a lock"),
            UvRefusal::WrongOldPin {
                attempts_remaining, ..
            } => format!(
                "the PIN is wrong; {attempts_remaining} attempt(s) left before a lock; {}",
                crate::operations::uv_pin::OLD_PIN_ADVICE
            ),
            UvRefusal::Spent => "this user verification has already been used for a signature; \
                 approve the envelope again"
                .into(),
            UvRefusal::Declined => "the approval was declined".into(),
            UvRefusal::Locked { .. } => "too many wrong PINs; the PIN is locked for now".into(),
            UvRefusal::FactorRefused(why) => format!("this factor is refused: {why}"),
            UvRefusal::App(e) => e.to_string(),
        }
    }

    /// The `notSignable` `details`, exactly the members 0.4's `detailsSchema`
    /// admits: `reason`, and `attemptsRemaining` / `lockedUntil` (RFC 3339)
    /// where they apply.
    #[must_use]
    pub fn details(&self) -> Value {
        let mut out = json!({ "reason": self.reason() });
        match self {
            UvRefusal::WrongPin {
                attempts_remaining,
                locked_until,
            }
            | UvRefusal::WrongOldPin {
                attempts_remaining,
                locked_until,
            } => {
                out["attemptsRemaining"] = json!(attempts_remaining);
                if let Some(t) = locked_until.and_then(rfc3339) {
                    out["lockedUntil"] = json!(t);
                }
            }
            UvRefusal::Locked { locked_until } => {
                if let Some(t) = rfc3339(*locked_until) {
                    out["lockedUntil"] = json!(t);
                }
            }
            _ => {}
        }
        out
    }

    /// Whether the refusal is worth a security alert: a user verification
    /// that was presented and failed, or was replayed. A missing one, or a
    /// factor refused by policy, is a client that has not caught up.
    #[must_use]
    pub fn security_alert(&self) -> bool {
        matches!(
            self,
            UvRefusal::Invalid(_)
                | UvRefusal::WrongPin { .. }
                | UvRefusal::WrongOldPin { .. }
                | UvRefusal::Spent
                | UvRefusal::Locked { .. }
        )
    }
}

/// The principal's user verification of one envelope, verified under item 7a.
/// Constructed only by [`verify`]; [`spend`] consumes it once the signature is
/// made.
#[derive(Debug)]
pub struct VerifiedUserVerification {
    kind: &'static str,
    signer: String,
    decision_id: String,
    digest: [u8; 32],
    device_did: String,
    /// The decision's `issuedAt`: its spent record is kept until the
    /// acceptance window around it has passed.
    issued_at: SystemTime,
}

impl VerifiedUserVerification {
    /// What proved it: `hardwareKey`, `prfSealedKey`, `webauthn` or `pin`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// The DID that made the decision's proof.
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.signer
    }

    /// The decision's `id`.
    #[must_use]
    pub fn decision_id(&self) -> &str {
        &self.decision_id
    }

    /// The requesting device it was verified for.
    #[must_use]
    pub fn device_did(&self) -> &str {
        &self.device_did
    }

    /// The envelope digest it approves, as `z…` multibase.
    #[must_use]
    pub fn digest_multibase(&self) -> String {
        sha256_digest_multibase(&self.digest)
    }

    /// Whether it approves exactly `unsigned_envelope`.
    #[must_use]
    pub fn binds(&self, unsigned_envelope: &Value) -> bool {
        envelope_digest(unsigned_envelope).is_ok_and(|d| d == self.digest)
    }
}

/// What [`verify`] and [`spend`] read and write.
#[non_exhaustive]
pub struct UvDeps<'a> {
    /// ACL rows: each device's binding, UV key and PIN guess limit.
    pub acl_ks: &'a KeyspaceHandle,
    /// Where spent decision ids are recorded.
    pub task_consent_ks: &'a KeyspaceHandle,
    /// This VTA's DID: a decision addressed elsewhere is refused, and with no
    /// DID every decision is.
    pub vta_did: Option<&'a str>,
    /// Where refused PIN proofs are audited.
    pub audit: &'a vta_audit::SharedAuditSink,
}

impl<'a> UvDeps<'a> {
    /// What [`verify`] and [`spend`] read and write.
    #[must_use]
    pub fn new(
        acl_ks: &'a KeyspaceHandle,
        task_consent_ks: &'a KeyspaceHandle,
        vta_did: Option<&'a str>,
        audit: &'a vta_audit::SharedAuditSink,
    ) -> Self {
        Self {
            acl_ks,
            task_consent_ks,
            vta_did,
            audit,
        }
    }
}

/// The evidence a decision carries, as this gate reads it.
enum Evidence {
    None,
    Webauthn(Value),
    ApproverSigned,
    Pin(String),
}

/// What the gate reads of a decision's payload, from its version's generated
/// type.
struct DecisionView {
    approve: bool,
    challenge: String,
    payload_digest: String,
    evidence: Evidence,
}

fn read_decision(minor: u32, payload: Value) -> Result<DecisionView, UvRefusal> {
    let bad = || UvRefusal::Invalid("the decision's payload does not match its schema".into());
    if minor == 3 {
        let p: decision_v0_3::Payload = serde_json::from_value(payload).map_err(|_| bad())?;
        let evidence = match p.evidence {
            None => Evidence::None,
            Some(decision_v0_3::Evidence::Webauthn { assertion }) => {
                Evidence::Webauthn(serde_json::to_value(assertion).map_err(|_| bad())?)
            }
            Some(decision_v0_3::Evidence::ApproverSigned { .. }) => Evidence::ApproverSigned,
            Some(decision_v0_3::Evidence::Pin { proof }) => Evidence::Pin(proof.to_string()),
            #[allow(unreachable_patterns)]
            Some(_) => return Err(bad()),
        };
        return Ok(DecisionView {
            approve: p.decision == decision_v0_3::Decision::Approve,
            challenge: p.challenge.to_string(),
            payload_digest: p.payload_digest.to_string(),
            evidence,
        });
    }
    let p: decision_v0_2::Payload = serde_json::from_value(payload).map_err(|_| bad())?;
    let evidence = match p.evidence {
        None => Evidence::None,
        Some(decision_v0_2::Evidence::Webauthn { assertion }) => {
            Evidence::Webauthn(serde_json::to_value(assertion).map_err(|_| bad())?)
        }
        Some(decision_v0_2::Evidence::ApproverSigned { .. }) => Evidence::ApproverSigned,
        #[allow(unreachable_patterns)]
        Some(_) => return Err(bad()),
    };
    Ok(DecisionView {
        approve: p.decision == decision_v0_2::Decision::Approve,
        challenge: p.challenge.to_string(),
        payload_digest: p.payload_digest.to_string(),
        evidence,
    })
}

/// Verify `user_verification` — the request's member as received — as the
/// principal's user verification of `unsigned_envelope`, for the requesting
/// device `device_did` (item 7a).
///
/// Spends nothing: a PIN proof is counted against the guess limit (a correct
/// one resets it), and nothing else is written. The caller signs, then
/// [`spend`]s.
pub async fn verify(
    deps: &UvDeps<'_>,
    device_did: &str,
    user_verification: Option<&Value>,
    unsigned_envelope: &Value,
    now: SystemTime,
) -> Result<VerifiedUserVerification, UvRefusal> {
    let uv = user_verification.ok_or(UvRefusal::Required)?;
    if uv.get("remote").is_some() {
        // Form 2. Item 7a lets the maintainer refuse it by policy; this VTA
        // does until the remote-approval leg is served.
        return Err(UvRefusal::FactorRefused(
            "remote approval (form 2) is not served by this VTA yet; approve with a \
             user-verification decision (form 1)"
                .into(),
        ));
    }
    let invalid = |why: &str| UvRefusal::Invalid(why.to_string());
    let obj = uv
        .as_object()
        .ok_or_else(|| invalid("userVerification is neither a decision nor a remote approval"))?;

    // The requesting device: an enrolled, active device. A consumer holding
    // `SignTrustTask` that is not one (an agent service) satisfies no form.
    let entry = get_acl_entry(deps.acl_ks, device_did)
        .await?
        .ok_or_else(|| invalid("the requesting party is not an enrolled device"))?;
    let binding = entry
        .device
        .as_ref()
        .ok_or_else(|| invalid("the requesting party is not an enrolled device"))?;
    if binding.disabled_at.is_some() || binding.wiped_at.is_some() {
        return Err(invalid("the requesting device is disabled"));
    }

    // 1. A task-consent/decision, 0.2 or later — of the versions this build
    //    knows, 0.2 and 0.3.
    let minor = obj
        .get("type")
        .and_then(Value::as_str)
        .and_then(|t| t.parse::<TypeUri>().ok())
        .filter(|t| !t.is_response() && t.slug() == DECISION_SLUG && t.major() == 0)
        .filter(|t| TypeUri::canonical(t.slug(), t.major(), t.minor()).is_ok_and(|c| c == t.bare()))
        .map(|t| t.minor())
        .filter(|m| matches!(m, 2 | 3))
        .ok_or_else(|| invalid("userVerification must be a task-consent/decision 0.2 or 0.3"))?;
    let str_member = |k: &str| obj.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
    let decision_id = str_member("id")
        .ok_or_else(|| invalid("the decision has no id"))?
        .to_string();

    // 2. Addressed to this VTA, fresh.
    let vta_did = deps
        .vta_did
        .ok_or_else(|| invalid("this VTA has no DID a decision could be addressed to"))?;
    let recipient = str_member("recipient").unwrap_or_default();
    if recipient != vta_did {
        return Err(invalid("the decision must be addressed to this VTA"));
    }
    let issued_at = str_member("issuedAt")
        .and_then(crate::clock::parse)
        .ok_or_else(|| invalid("the decision needs an RFC 3339 issuedAt"))?;
    if crate::clock::secs_between(now, issued_at).abs() > MAX_SKEW_SECS {
        return Err(invalid("the decision is outside the acceptance window"));
    }
    if let Some(exp) = obj.get("expiresAt") {
        let live = exp
            .as_str()
            .and_then(crate::clock::parse)
            .is_some_and(|t| t > now);
        if !live {
            return Err(invalid("the decision has expired"));
        }
    }

    let mut view = read_decision(minor, obj.get("payload").cloned().unwrap_or(Value::Null))?;
    if !view.approve {
        return Err(invalid("the decision does not approve the envelope"));
    }

    // 3. Bound to this envelope: challenge and payloadDigest are both its
    //    digest, compared as decoded multihashes.
    let expected = envelope_digest(unsigned_envelope)?;
    if sha256_from_digest_multibase(&view.payload_digest) != Some(expected) {
        return Err(invalid("payloadDigest is not the digest of this envelope"));
    }
    if sha256_from_digest_multibase(&view.challenge) != Some(expected) {
        return Err(invalid("challenge is not the digest of this envelope"));
    }

    // Never accepted before. Checked here so a spent decision costs no PIN
    // guess; [`spend`] is what makes it single use.
    if deps
        .task_consent_ks
        .get_raw(spent_key(&decision_id))
        .await?
        .is_some()
    {
        return Err(UvRefusal::Spent);
    }

    // The proof, verified over the decision as received, under the
    // relationship its version names, against `did:key` only (a UV key and a
    // device's transport key are both `did:key`s; nothing here resolves).
    let signer = vti_common::auth::verify_approval_proof_value(
        uv,
        &vti_common::auth::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .map_err(|e| {
        tracing::info!(cause = ?e.cause(), "sign-trust-task 0.4: decision proof refused");
        invalid("the decision's proof does not verify")
    })?;
    if str_member("issuer") != Some(signer.as_str()) {
        return Err(invalid("the decision's issuer did not sign it"));
    }

    // 4. Proved by the device's UV key, or by the device's own key with
    //    evidence.
    let uv_key: Option<&UvKey> = binding.uv_key.as_ref();
    let enrolled_uv_did = uv_key.and_then(|k| match &k.enrolment.key {
        UvKeyMaterial::HardwareKey { did } | UvKeyMaterial::PrfSealedKey { did } => {
            Some(did.as_str())
        }
        _ => None,
    });
    let kind = if enrolled_uv_did == Some(signer.as_str()) {
        // A UV key that is the device's own transport key is no second
        // factor: anything holding the device key could approve. Enrolment
        // refuses one now; a binding stored before that is refused here.
        if uv_key.is_some_and(|k| k.enrolment.is_device_key(device_did)) {
            return Err(invalid(
                "the device's enrolled user-verification key is its own transport key, which \
                 verifies no user; enrol a separate user-verification key",
            ));
        }
        if !matches!(view.evidence, Evidence::None) {
            return Err(invalid(
                "a decision by the device's user-verification key carries no evidence",
            ));
        }
        match uv_key.map(|k| &k.enrolment.key) {
            Some(UvKeyMaterial::HardwareKey { .. }) => "hardwareKey",
            _ => "prfSealedKey",
        }
    } else if signer == device_did {
        match std::mem::replace(&mut view.evidence, Evidence::None) {
            Evidence::None => {
                return Err(invalid(
                    "a decision by the device's own key must carry evidence",
                ));
            }
            Evidence::ApproverSigned => {
                return Err(UvRefusal::FactorRefused(
                    "approverSigned: this VTA enrols no step-up approvers to a principal".into(),
                ));
            }
            Evidence::Webauthn(assertion) => {
                let Some(UvKeyMaterial::Webauthn {
                    credential_id,
                    public_key_multibase,
                    rp_id,
                    origin,
                }) = uv_key.map(|k| &k.enrolment.key)
                else {
                    return Err(invalid("no passkey is enrolled for this device"));
                };
                let assertion: decision_v0_2::AssertionResponse = serde_json::from_value(assertion)
                    .map_err(|_| invalid("the WebAuthn assertion is malformed"))?;
                super::oob_sign_in::verify_passkey(
                    &assertion,
                    &view.challenge,
                    credential_id,
                    public_key_multibase,
                    rp_id,
                    origin,
                    device_did,
                )
                .await
                .map_err(UvRefusal::Invalid)?;
                "webauthn"
            }
            Evidence::Pin(proof) => {
                let Some(key) =
                    uv_key.filter(|k| matches!(k.enrolment.key, UvKeyMaterial::VtaPin { .. }))
                else {
                    return Err(invalid("no PIN verifier is enrolled for this device"));
                };
                // decision/0.3 consumer item 7: the verifier is kept encrypted
                // at rest. On a store that is not sealed it is not, and the
                // factor is refused rather than relied on.
                if !deps.acl_ks.is_encrypted() {
                    return Err(UvRefusal::FactorRefused(
                        "pin: this VTA's store is not sealed, so the PIN verifier is not \
                         encrypted at rest"
                            .into(),
                    ));
                }
                // Last, after every other check of the form: only a party
                // holding the device's key makes a guess count.
                check_pin(deps, device_did, key, recipient, &view, &proof, now).await?;
                "pin"
            }
        }
    } else {
        return Err(invalid(
            "the decision is signed by neither the requesting device's user-verification key \
             nor the device itself",
        ));
    };

    Ok(VerifiedUserVerification {
        kind,
        signer,
        decision_id,
        digest: expected,
        device_did: device_did.to_string(),
        issued_at,
    })
}

/// Check a decision/0.3 `pin` proof against the device's verifier, under the
/// guess limit, auditing a refusal (counts and instants only).
async fn check_pin(
    deps: &UvDeps<'_>,
    device_did: &str,
    key: &UvKey,
    recipient: &str,
    view: &DecisionView,
    proof: &str,
    now: SystemTime,
) -> Result<(), UvRefusal> {
    use crate::operations::uv_pin::{self, PinRefusal};
    let message = uv_pin::decision_pin_message(recipient, &view.challenge, &view.payload_digest);
    match uv_pin::check(
        deps.acl_ks,
        device_did,
        key,
        &message,
        proof,
        crate::clock::unix_secs(now),
    )
    .await
    {
        Ok(()) => Ok(()),
        Err(refusal) => {
            uv_pin::audit_refusal(deps.audit, device_did, "sign-trust-task", &refusal).await;
            Err(match refusal {
                PinRefusal::Locked { locked_until } => UvRefusal::Locked { locked_until },
                PinRefusal::Wrong {
                    attempts_remaining,
                    locked_until,
                    ..
                } if uv_pin::is_undecided(deps.acl_ks, key).await => UvRefusal::WrongOldPin {
                    attempts_remaining,
                    locked_until,
                },
                PinRefusal::Wrong {
                    attempts_remaining,
                    locked_until,
                    ..
                } => UvRefusal::WrongPin {
                    attempts_remaining,
                    locked_until,
                },
                PinRefusal::Malformed => UvRefusal::Invalid(
                    "the PIN proof must be a 64-byte Ed25519 signature in base64url".into(),
                ),
                PinRefusal::SaltReused => UvRefusal::Invalid(
                    "this PIN's salt is not registered to this device (another enrolment holds it, or it was never claimed), so it is no longer accepted; \
                     enrol a new PIN"
                        .into(),
                ),
                PinRefusal::NotAPin => UvRefusal::App(AppError::Internal(
                    "the stored PIN verifier is unreadable".into(),
                )),
                PinRefusal::App(e) => UvRefusal::App(e),
                #[allow(unreachable_patterns)]
                _ => UvRefusal::Invalid("the PIN proof was refused".into()),
            })
        }
    }
}

/// Spend `uv` on the signature of the envelope `envelope_id`: record its
/// decision `id` as spent, in one conditional write. Called after the
/// signature is made and before it is released, so a refusal before it spends
/// nothing, and a race between two requests carrying one decision releases one
/// signature. The record keeps no proof.
pub async fn spend(
    deps: &UvDeps<'_>,
    uv: VerifiedUserVerification,
    envelope_id: &str,
    now: SystemTime,
) -> Result<(), UvRefusal> {
    let marker = json!({
        "decisionId": uv.decision_id,
        "kind": uv.kind,
        "signer": uv.signer,
        "device": uv.device_did,
        "digest": sha256_digest_multibase(&uv.digest),
        "envelopeId": envelope_id,
        "spentAt": crate::clock::rfc3339_offset(now),
        "keepUntil": spent_keep_until(uv.issued_at),
    });
    if deps
        .task_consent_ks
        .insert_if_absent(spent_key(&uv.decision_id), &marker)
        .await?
    {
        Ok(())
    } else {
        Err(UvRefusal::Spent)
    }
}

/// Until when (unix seconds) a spent decision's record is kept: past the
/// acceptance window around its `issuedAt`, after which [`verify`] refuses the
/// decision as stale anyway — doubled, so a clock step never reopens it.
fn spent_keep_until(issued_at: SystemTime) -> i64 {
    crate::clock::unix_secs(issued_at).saturating_add(2 * MAX_SKEW_SECS)
}

/// Delete the spent records ([`spend`]) whose decision can no longer be
/// accepted. The storage thread runs this on its interval. A row without a
/// readable `keepUntil` is kept: removing it could reopen a decision.
pub async fn sweep_spent(
    task_consent_ks: &KeyspaceHandle,
    now: SystemTime,
) -> Result<usize, AppError> {
    let now = crate::clock::unix_secs(now);
    let mut removed = 0;
    for (key, value) in task_consent_ks.prefix_iter_raw(SPENT_PREFIX).await? {
        let keep_until = serde_json::from_slice::<Value>(&value)
            .ok()
            .and_then(|v| v.get("keepUntil").and_then(Value::as_i64));
        if keep_until.is_some_and(|t| t < now) {
            task_consent_ks.remove(key).await?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Record `decision_id` as spent, as a concurrent request carrying the same
/// decision would between this request's verification and its spend: the
/// handler's lost-race path is tested through it.
#[cfg(test)]
pub(crate) async fn spend_ahead(task_consent_ks: &KeyspaceHandle, decision_id: &str) {
    task_consent_ks
        .insert(
            spent_key(decision_id),
            &json!({ "decisionId": decision_id, "keepUntil": i64::MAX }),
        )
        .await
        .expect("record the decision spent");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(s: &str) -> String {
        format!("https://trusttasks.org/spec/{s}")
    }

    #[test]
    fn item_7a_covers_the_three_slugs_in_any_version_and_nothing_else() {
        for (t, declining) in [
            ("auth/oob/grant/0.5", "decline"),
            ("auth/oob/grant/0.3", "decline"),
            ("auth/oob/grant/9.9", "decline"),
            ("auth/step-up/approve-response/0.8", "denied"),
            ("task-consent/decision/0.3", "deny"),
            ("task-consent/decision/0.3#request", "deny"),
        ] {
            let uri: TypeUri = spec(t).parse().unwrap();
            assert_eq!(declining_value(&uri), Some(declining), "{t}");
        }
        for t in [
            spec("task-consent/decision/0.3#response"),
            spec("confirm/response/0.1"),
            spec("auth/oob/identify/0.2"),
            spec("acl/grant/0.3"),
            "https://registry.example/spec/auth/oob/grant/0.5".to_string(),
        ] {
            let uri: TypeUri = t.parse().unwrap();
            assert_eq!(declining_value(&uri), None, "{t}");
        }
    }

    #[test]
    fn only_the_exact_declining_value_needs_no_user_verification() {
        let env = |t: &str, decision: Value| json!({ "type": spec(t), "payload": { "decision": decision } });
        assert_eq!(
            requirement(&env("auth/oob/grant/0.5", json!("decline"))),
            Requirement::Declines
        );
        assert_eq!(
            requirement(&env("auth/step-up/approve-response/0.8", json!("denied"))),
            Requirement::Declines
        );
        assert_eq!(
            requirement(&env("task-consent/decision/0.3", json!("deny"))),
            Requirement::Declines
        );
        for (t, d) in [
            ("auth/oob/grant/0.5", json!("approve")),
            ("auth/oob/grant/0.5", json!("Decline")),
            ("auth/oob/grant/0.5", json!("deny")),
            ("auth/step-up/approve-response/0.8", json!("decline")),
            ("task-consent/decision/0.3", json!(false)),
            ("task-consent/decision/0.3", Value::Null),
        ] {
            assert_eq!(
                requirement(&env(t, d.clone())),
                Requirement::Needed,
                "{t} {d}"
            );
        }
        assert_eq!(
            requirement(&json!({ "type": spec("task-consent/decision/0.3"), "payload": {} })),
            Requirement::Needed
        );
        assert_eq!(
            requirement(&env("acl/grant/0.3", json!("approve"))),
            Requirement::NotCovered
        );
    }

    #[test]
    fn details_carry_only_the_schemas_members() {
        let d = UvRefusal::WrongPin {
            attempts_remaining: 2,
            locked_until: None,
        }
        .details();
        assert_eq!(
            d,
            json!({ "reason": "userVerificationInvalid", "attemptsRemaining": 2 })
        );
        let old = UvRefusal::WrongOldPin {
            attempts_remaining: 2,
            locked_until: None,
        };
        assert_eq!(old.details(), d);
        assert!(old.message().contains("connect the browser again"));
        let d = UvRefusal::Locked {
            locked_until: 1_800_000_000,
        }
        .details();
        assert_eq!(d["reason"], "userVerificationLocked");
        assert!(
            d["lockedUntil"]
                .as_str()
                .is_some_and(|t| crate::clock::parse(t).is_some()),
            "{d}"
        );
        for r in [
            UvRefusal::Required,
            UvRefusal::Spent,
            UvRefusal::Declined,
            UvRefusal::FactorRefused("x".into()),
            UvRefusal::Invalid("x".into()),
        ] {
            let d = r.details();
            assert_eq!(d.as_object().unwrap().len(), 1, "{d}");
        }
    }
}

/// The checks of form 1, one at a time: each test changes one thing about an
/// otherwise valid decision and asserts the refusal names that rule, so
/// removing a check fails its test.
#[cfg(test)]
mod form_one_tests {
    use super::*;
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    use affinidi_secrets_resolver::secrets::Secret;

    const DEVICE_SEED: u8 = 0xd1;
    const UV_SEED: u8 = 0xd2;

    struct Fixture {
        state: crate::server::AppState,
        _dir: tempfile::TempDir,
        vta_did: String,
        device: String,
        uv_did: String,
        uv: Secret,
        envelope: Value,
    }

    fn ed25519(seed: u8) -> (String, Secret) {
        let probe = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let mb = probe.get_public_keymultibase().unwrap();
        let did = format!("did:key:{mb}");
        let secret = Secret::generate_ed25519(Some(&format!("{did}#{mb}")), Some(&[seed; 32]));
        (did, secret)
    }

    /// An enrolled device whose UV key is a PRF-sealed Ed25519 key, and an
    /// unsigned `grant/0.5` to approve.
    async fn fixture(binding: impl FnOnce(&mut vti_common::acl::DeviceBinding)) -> Fixture {
        let (state, dir) = crate::test_support::build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        let (device, _) = ed25519(DEVICE_SEED);
        let (uv_did, uv) = ed25519(UV_SEED);
        let mut b = vti_common::acl::DeviceBinding {
            device_id: "wallet".into(),
            display_name: "wallet".into(),
            platform: None,
            registered_at: "2026-12-01T00:00:00Z".into(),
            last_seen_at: None,
            disabled_at: None,
            wiped_at: None,
            hpke_public_key: None,
            wake: None,
            uv_key: Some(UvKey {
                enrolment: serde_json::from_value(json!({
                    "kind": "prfSealedKey",
                    "did": uv_did,
                    "hardwareBacked": false,
                    "biometricGated": false,
                }))
                .unwrap(),
                enrolled_at: "2026-12-01T00:00:00Z".into(),
            }),
        };
        binding(&mut b);
        let mut entry = vti_common::acl::AclEntry::new(&device, vti_common::acl::Role::Admin, "t");
        entry.device = Some(b);
        vti_common::acl::store_acl_entry(&state.acl_ks, &entry)
            .await
            .unwrap();
        let envelope = json!({
            "id": "urn:uuid:7a7a7a7a-0000-4000-8000-000000000001",
            "type": "https://trusttasks.org/spec/auth/oob/grant/0.5",
            "issuer": "did:key:z6MkPrincipal",
            "recipient": "did:web:vtc.example",
            "issuedAt": crate::clock::rfc3339_secs(crate::clock::now()),
            "payload": { "decision": "approve" },
        });
        Fixture {
            state,
            _dir: dir,
            vta_did,
            device,
            uv_did,
            uv,
            envelope,
        }
    }

    impl Fixture {
        fn deps(&self) -> UvDeps<'_> {
            UvDeps::new(
                &self.state.acl_ks,
                &self.state.task_consent_ks,
                Some(&self.vta_did),
                &self.state.audit_sink,
            )
        }

        /// A decision/0.3 by the UV key approving the envelope, `tweak`ed
        /// before it is signed.
        async fn decision(&self, tweak: impl FnOnce(&mut Value)) -> Value {
            let digest = sha256_digest_multibase(&envelope_digest(&self.envelope).unwrap());
            let mut unsigned = json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": "https://trusttasks.org/spec/task-consent/decision/0.3",
                "issuer": self.uv_did,
                "recipient": self.vta_did,
                "issuedAt": crate::clock::rfc3339_secs(crate::clock::now()),
                "payload": { "challenge": digest, "payloadDigest": digest, "decision": "approve" },
            });
            tweak(&mut unsigned);
            let proof = DataIntegrityProof::sign(
                &unsigned,
                &self.uv,
                SignOptions::new().with_proof_purpose("authentication"),
            )
            .await
            .unwrap();
            unsigned["proof"] = serde_json::to_value(proof).unwrap();
            unsigned
        }

        async fn verify(&self, decision: &Value) -> Result<VerifiedUserVerification, UvRefusal> {
            verify(
                &self.deps(),
                &self.device,
                Some(decision),
                &self.envelope,
                crate::clock::now(),
            )
            .await
        }
    }

    fn refused_for(r: Result<VerifiedUserVerification, UvRefusal>, rule: &str) {
        match r {
            Err(UvRefusal::Invalid(why)) => assert!(why.contains(rule), "{why}"),
            other => panic!("expected an invalid refusal naming {rule:?}: {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_unchanged_decision_is_accepted() {
        let f = fixture(|_| {}).await;
        let d = f.decision(|_| {}).await;
        let v = f.verify(&d).await.expect("accepted");
        assert_eq!(v.kind(), "prfSealedKey");
        assert!(v.binds(&f.envelope));
    }

    #[tokio::test]
    async fn a_decision_addressed_to_another_party_is_refused() {
        let f = fixture(|_| {}).await;
        let d = f
            .decision(|d| d["recipient"] = json!("did:web:elsewhere.example"))
            .await;
        refused_for(f.verify(&d).await, "addressed to this VTA");
    }

    #[tokio::test]
    async fn a_stale_decision_is_refused() {
        let f = fixture(|_| {}).await;
        let stale = crate::clock::rfc3339_secs(crate::clock::add_secs(
            crate::clock::now(),
            -(MAX_SKEW_SECS + 60),
        ));
        let d = f.decision(|d| d["issuedAt"] = json!(stale)).await;
        refused_for(f.verify(&d).await, "acceptance window");
    }

    #[tokio::test]
    async fn an_expired_decision_is_refused() {
        let f = fixture(|_| {}).await;
        let past = crate::clock::rfc3339_secs(crate::clock::add_secs(crate::clock::now(), -1));
        let d = f.decision(|d| d["expiresAt"] = json!(past)).await;
        refused_for(f.verify(&d).await, "expired");
    }

    #[tokio::test]
    async fn a_decision_whose_issuer_did_not_sign_it_is_refused() {
        let f = fixture(|_| {}).await;
        let device = f.device.clone();
        let d = f.decision(|d| d["issuer"] = json!(device)).await;
        refused_for(f.verify(&d).await, "issuer did not sign it");
    }

    #[tokio::test]
    async fn a_disabled_or_wiped_device_is_refused() {
        let f = fixture(|b| b.disabled_at = Some("2026-12-02T00:00:00Z".into())).await;
        let d = f.decision(|_| {}).await;
        refused_for(f.verify(&d).await, "disabled");
        let f = fixture(|b| b.wiped_at = Some("2026-12-02T00:00:00Z".into())).await;
        let d = f.decision(|_| {}).await;
        refused_for(f.verify(&d).await, "disabled");
    }

    /// A binding stored before enrolment refused it, whose UV key is the
    /// device's own transport key, approves nothing.
    #[tokio::test]
    async fn a_uv_key_that_is_the_devices_own_key_is_refused_at_use() {
        let (device, device_key) = ed25519(DEVICE_SEED);
        let f = fixture(|b| {
            b.uv_key = Some(UvKey {
                enrolment: serde_json::from_value(json!({
                    "kind": "prfSealedKey",
                    "did": device,
                    "hardwareBacked": false,
                    "biometricGated": false,
                }))
                .unwrap(),
                enrolled_at: "2026-12-01T00:00:00Z".into(),
            });
        })
        .await;
        let mut f = f;
        f.uv_did = f.device.clone();
        f.uv = device_key;
        let d = f.decision(|_| {}).await;
        let r = f.verify(&d).await;
        assert!(
            matches!(&r, Err(e) if e.security_alert()),
            "an alerting refusal: {r:?}"
        );
        refused_for(r, "own transport key");
    }

    /// A consumer holding `SignTrustTask` that is no enrolled device (an agent
    /// service) satisfies no form, its own key and decision notwithstanding.
    #[tokio::test]
    async fn a_caller_that_is_not_a_device_is_refused() {
        let f = fixture(|_| {}).await;
        let d = f.decision(|_| {}).await;
        // An ACL entry with no device binding.
        let agent = "did:key:z6MkAgentAgentAgentAgentAgentAgentAgentAgentAg";
        vti_common::acl::store_acl_entry(
            &f.state.acl_ks,
            &vti_common::acl::AclEntry::new(agent, vti_common::acl::Role::Admin, "t"),
        )
        .await
        .unwrap();
        let r = verify(&f.deps(), agent, Some(&d), &f.envelope, crate::clock::now()).await;
        refused_for(r, "not an enrolled device");
        // No ACL entry at all.
        let r = verify(
            &f.deps(),
            "did:key:z6MkNobody",
            Some(&d),
            &f.envelope,
            crate::clock::now(),
        )
        .await;
        refused_for(r, "not an enrolled device");
    }

    /// Two requests carrying one decision both verify; the spend is the one
    /// conditional write, so only the first signature is released.
    #[tokio::test]
    async fn a_decision_is_spent_once_when_two_requests_race() {
        let f = fixture(|_| {}).await;
        let d = f.decision(|_| {}).await;
        let first = f.verify(&d).await.expect("accepted");
        let second = f.verify(&d).await.expect("accepted: nothing spent yet");
        spend(&f.deps(), first, "urn:uuid:e1", crate::clock::now())
            .await
            .expect("the first spend wins");
        let r = spend(&f.deps(), second, "urn:uuid:e1", crate::clock::now()).await;
        assert!(matches!(r, Err(UvRefusal::Spent)), "{r:?}");
        // And a later request meets the spent record at verification.
        assert!(matches!(f.verify(&d).await, Err(UvRefusal::Spent)));
    }

    /// The sweep removes a spent record only once its decision would be
    /// refused as stale; the record holds no proof.
    #[tokio::test]
    async fn a_spent_record_is_swept_after_the_acceptance_window() {
        let f = fixture(|_| {}).await;
        let d = f.decision(|_| {}).await;
        let v = f.verify(&d).await.unwrap();
        spend(&f.deps(), v, "urn:uuid:e1", crate::clock::now())
            .await
            .unwrap();
        let ks = &f.state.task_consent_ks;
        let now = crate::clock::now();
        assert_eq!(
            sweep_spent(ks, now).await.unwrap(),
            0,
            "still in its window"
        );
        assert!(matches!(f.verify(&d).await, Err(UvRefusal::Spent)));
        let later = crate::clock::add_secs(now, 2 * MAX_SKEW_SECS + 60);
        assert_eq!(sweep_spent(ks, later).await.unwrap(), 1);
        // Gone from the record, the decision is stale by then all the same.
        let r = verify(&f.deps(), &f.device, Some(&d), &f.envelope, later).await;
        refused_for(r, "acceptance window");
    }
}
