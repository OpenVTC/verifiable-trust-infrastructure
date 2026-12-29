//! AAL step-up gate verification (`auth/step-up/approve-response/0.7` and
//! `0.8`).
//!
//! The relying party (this VTA) elevates a session only when the approve-
//! response carries exactly one verifiable cryptographic gate, per the spec's
//! consumer conformance rules:
//!
//! - **did-signed** — the document's Data Integrity proof (`eddsa-jcs-2022`)
//!   verifies under a key the subject controls, and the proof's
//!   `verificationMethod` DID equals the subject. [`verify_did_signed_gate`].
//! - **webauthn** — the carried assertion verifies per WebAuthn L2 §7.2 against
//!   the bound challenge (handled by the approve-response handler reusing
//!   `verify_passkey_login`), by a passkey verification method of the
//!   approver's own DID, with user verification.
//!
//! A proof, wherever one is carried, is the approver's own: on 0.7 made for
//! `assertionMethod` with a key the approver lists under `assertionMethod`, as
//! the did-hosting RP's `verify_approval` requires; on 0.8 made for
//! `authentication` with a key the approver lists under `authentication` — the
//! version an approver at key level 2 or 3 signs with its `operational` key
//! (VTI-KEY-089, VTI-KEY-234). [`crate::auth::verify_approval_proof`] picks
//! the relationship by the document's version and refuses the other. The two
//! versions' payloads are one schema, read through 0.7's generated type
//! ([`read_payload`]).
//! 0.7 requires one on a `didSigned` answer and on every denial; a `webauthn`
//! approval may carry none, its assertion being the evidence, and then decides
//! nothing the assertion and this VTA's own state do not (consumer item 4a).
//!
//! This module is the did-signed verifier; the handler that consumes the
//! pending step-up, dispatches on `evidence.kind`, and elevates the session
//! lands alongside it.
//!
//! The *request* leg (`auth/step-up/approve-request/0.5`, minted by
//! [`mint_pending_step_up`]) is **signed by this VTA** — `eddsa-jcs-2022`,
//! `authentication` by its operational key, issuer DID == the proof's
//! `verificationMethod` DID —
//! the same shape as `task-consent` ([`super::consent_request`]) and the
//! spec's REQUIRED proof. Both request legs put prose (`reason`) in front of
//! a human, so the request must be attributable to its issuer, and the signed
//! document doubles as retainable evidence of exactly what was asked. The
//! challenge binding still carries the decision's freshness — the signature
//! authenticates the ask, the challenge scopes the approval.

// Only the DIDComm send below bounds its delivery window.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_secrets_resolver::secrets::Secret;
use base64::Engine as _;
use base64::engine::general_purpose;
use serde_json::{Value, json};
use vti_specs::auth::step_up::approve_request::v0_5 as approve_request;
use vti_specs::auth::step_up::approve_response::v0_7 as approve_response;
use vti_specs::auth::step_up::approve_response::v0_8 as approve_response_v0_8;
// Only the DIDComm sends name the envelope; TSP carries the document bytes
// directly, so this is unused when the binding is compiled out. Imported from the
// binding crate rather than copied — one source, no local literals (#900).
#[cfg(feature = "didcomm")]
use trust_tasks_didcomm::ENVELOPE_TYPE as TRUST_TASK_ENVELOPE_TYPE;
use trust_tasks_rs::{RejectReason, TrustTask};
use uuid::Uuid;
#[cfg(feature = "didcomm")]
use vti_specs::push::wake::v0_2 as push_wake;

use crate::audit::audit;
use crate::auth::AuthClaims;
use crate::auth::session::{now_epoch, update_session_with};
use crate::operations::passkey_login::{VtaVmResolver, verify_passkey_login};
use crate::server::AppState;
use vti_common::acl::{delegated_any_approver_covers, get_acl_entry};
use vti_common::auth::step_up::{
    ConsumeOutcome, PendingStepUp, consume_pending_step_up, get_pending_step_up,
    new_pending_step_up, store_pending_step_up,
};
use vti_common::store::KeyspaceHandle;

use super::helpers::{TrustTaskOutcome, reject_with, success_response};

/// Why a step-up gate failed to verify. Maps to the spec's approve-response
/// error codes in the handler.
#[derive(Debug, PartialEq)]
pub(super) enum GateError {
    /// No verifiable gate present (`no_gate`).
    NoGate,
    /// The proof's verificationMethod DID is not the session subject
    /// (`subject_mismatch`).
    SubjectMismatch,
    /// The framework proof is present but failed verification (`proof_invalid`).
    ProofInvalid(String),
}

/// Verify the **did-signed** gate on an approve-response document.
///
/// `expected_signer` is the document `issuer` — the approver (the subject in
/// self step-up, the authorized delegated approver otherwise; the handler
/// authorizes which one it is before calling). Here we bind the *cryptographic*
/// identity: the proof's `verificationMethod` DID MUST equal the signer, and the
/// `eddsa-jcs-2022` signature MUST verify under that `did:key`.
///
/// The proof must be made for the relationship the document's version names —
/// `assertionMethod` on 0.7, `authentication` on 0.8 (VTI-KEY-089) — with a
/// key listed under it, and from an approver that separates its keys by role,
/// with its `operational` key (VTI-KEY-234).
///
/// `did:key` resolution is local (no I/O); the mobile holder key is always a
/// `did:key`, matching the engine's signing side.
pub(super) async fn verify_did_signed_gate(
    doc: &TrustTask<Value>,
    expected_signer: &str,
) -> Result<(), GateError> {
    use crate::auth::DiProofError;

    // Verify the eddsa-jcs-2022 proof via the single shared verifier (P1.4),
    // which returns the cryptographically-proven signer DID — over the document
    // as received when the spine recorded it (VTI-45).
    let signer_did = super::received::verify_approval_proof(
        doc,
        &crate::auth::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .map_err(|e| match e {
        DiProofError::NoProof => GateError::NoGate,
        DiProofError::NotDataIntegrity => {
            GateError::ProofInvalid("not a Data Integrity proof".to_string())
        }
        DiProofError::NoDid
        | DiProofError::ResolverFailed(_)
        | DiProofError::VerifyFailed(_)
        | DiProofError::WrongPurpose { .. }
        | DiProofError::UnsupportedDidMethod { .. } => GateError::ProofInvalid(e.to_string()),
        // `DiProofError` is `#[non_exhaustive]`: any other failure is an
        // invalid proof.
        _ => GateError::ProofInvalid(e.to_string()),
    })?;

    // Bind identity: the proven signer must be the expected signer (the document
    // `issuer`), so a valid proof by some *other* DID can't stand in for the
    // approver.
    if signer_did != expected_signer {
        return Err(GateError::SubjectMismatch);
    }

    Ok(())
}

/// Read an approve-response's payload, of either served version, as 0.7's
/// generated type.
///
/// 0.8's payload schema is 0.7's: the versions differ only in the relationship
/// the approver's proof is verified under (approve-response/0.8, Changes from
/// 0.7), which [`verify_did_signed_gate`] reads from the document's own type.
/// A 0.8 payload is parsed as 0.8's generated type first, so it is held to its
/// own schema; nothing is mirrored.
pub(super) fn read_payload(doc: &TrustTask<Value>) -> Result<approve_response::Payload, String> {
    if doc.type_uri.bare().to_string()
        == vta_sdk::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_8
    {
        serde_json::from_value::<approve_response_v0_8::Payload>(doc.payload.clone())
            .map_err(|e| e.to_string())?;
    }
    serde_json::from_value(doc.payload.clone()).map_err(|e| e.to_string())
}

/// A `task_failed` reject carrying a spec error code (e.g.
/// `auth/step-up/approve-response:challengeUnknown`) as the reason.
pub(super) fn step_up_failure(code: &str) -> RejectReason {
    RejectReason::TaskFailed {
        reason: code.to_string(),
        details: None,
    }
}

/// AAL ordinal for the `aal1 < aal2 < aal3` ceiling/floor comparison.
fn acr_rank(acr: &str) -> u8 {
    match acr {
        "aal3" => 3,
        "aal2" => 2,
        "aal1" => 1,
        _ => 0,
    }
}

fn gate_err_to_reject(e: GateError) -> RejectReason {
    match e {
        // Only reached with a proof present, so a missing one is the
        // framework's `proofRequired` (0.7 consumer item 1a), never `noGate`.
        GateError::NoGate => RejectReason::ProofRequired,
        GateError::SubjectMismatch => {
            step_up_failure("auth/step-up/approve-response:subjectMismatch")
        }
        GateError::ProofInvalid(reason) => RejectReason::ProofInvalid { reason },
    }
}

/// Verify the **webauthn** gate: map the carried assertion to
/// [`vti_webauthn::AssertionPayload`], resolve `credential.id` to one of the
/// subject's passkey verification methods, and verify per WebAuthn L2 §7.2
/// against the bound challenge (reusing [`verify_passkey_login`], exactly as
/// `auth/passkey/login/finish` does). Returns the `assertion_invalid` reject on
/// any verification failure.
async fn verify_webauthn_gate(
    state: &AppState,
    #[cfg_attr(not(feature = "webvh"), allow(unused))] approver: &str,
    subject: &str,
    challenge: &str,
    assertion: &approve_response::AssertionResponse,
) -> Result<(), RejectReason> {
    let did_resolver = state
        .did_resolver
        .clone()
        .ok_or_else(|| RejectReason::InternalError {
            reason: "DID resolver not configured".to_string(),
        })?;
    let public_url = state
        .config
        .read()
        .await
        .public_url
        .clone()
        .ok_or_else(|| RejectReason::InternalError {
            reason: "public_url not configured".to_string(),
        })?;
    let config = vti_webauthn::VerifierConfig::from_public_url(&public_url, true).map_err(|e| {
        RejectReason::InternalError {
            reason: format!("verifier config: {e}"),
        }
    })?;
    let resolver = VtaVmResolver::new(did_resolver);

    let invalid = || step_up_failure("auth/step-up/approve-response:assertionInvalid");
    let dec = |s: &str| {
        general_purpose::URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .or_else(|_| general_purpose::URL_SAFE.decode(s.as_bytes()))
    };

    let credential_id = dec(&assertion.id).map_err(|_| invalid())?;

    // Resolve credential.id → the approver's passkey VM (spec: resolve the
    // credential to the approver, whom the handler has already authorized for
    // the subject — the subject itself in self mode, the delegated approver
    // otherwise).
    //
    // Read from the approver's own locally-stored WebVH document
    // (`operations::passkey_vms`), not the generic DID resolver:
    // `webauthnCredentialId` is a VTA-specific verification-method property a
    // generic resolver round-trip does not preserve —
    // `passkey_login::enumerate_passkey_vms`'s own doc names this as an open
    // "Phase 3" gap. Reading the local document sidesteps it for the one
    // binding this gate actually needs; the signature itself still verifies
    // through the generic resolver below, over the standard
    // `publicKeyMultibase` that gap does not affect.
    #[cfg(feature = "webvh")]
    let found = crate::operations::passkey_vms::find_passkey_vm_by_credential_id(
        &state.webvh_ks,
        approver,
        &credential_id,
    )
    .await
    .map_err(|e| RejectReason::InternalError {
        reason: format!("passkey VM lookup: {e}"),
    })?;
    #[cfg(not(feature = "webvh"))]
    let found: Option<String> = None; // no webvh document, so no passkey VM either.
    let vm_url = found.ok_or_else(invalid)?;

    let payload = vti_webauthn::AssertionPayload {
        credential_id,
        authenticator_data: dec(&assertion.response.authenticator_data).map_err(|_| invalid())?,
        client_data_json: dec(&assertion.response.client_data_json).map_err(|_| invalid())?,
        signature: dec(&assertion.response.signature).map_err(|_| invalid())?,
        verification_method: vm_url,
    };

    let vm_url = payload.verification_method.clone();
    verify_passkey_login(&payload, challenge.as_bytes(), &resolver, &config)
        .await
        .map_err(|_| invalid())?;
    // `[webauthn.require]`, for both the approver's role and the subject's
    // (the stricter): a delegated approver of a lower role cannot answer an
    // administrator's step-up with a passkey below the administrator's
    // requirement. Re-checked now (a model revoked since enrolment stops).
    crate::operations::passkey_requirement::approver_passkey_meets_requirement(
        &crate::operations::passkey_requirement::PasskeyRequirementDeps::of(state).await,
        approver,
        subject,
        &vm_url,
        "stepUp",
    )
    .await
    .map_err(|_| invalid())
}

/// The checks that tie an approve-response's signer to the step-up it answers:
/// the echoed subject and session, and that the issuer is the approver the
/// relying party addressed (or, for delegated-any, an admin covering the
/// subject). Read-only, so it can run on a peeked record before the
/// single-use consume as well as on the consumed one (VTI-B180).
async fn authorize_step_up_signer(
    state: &AppState,
    doc: &TrustTask<Value>,
    pending: &PendingStepUp,
    subject: &str,
    payload: &approve_response::Payload,
    issuer: &str,
) -> Result<(), TrustTaskOutcome> {
    // Echoes: `sessionId` is present exactly when the pending step-up has a
    // session, and equals it when present (0.4 let a bound approval carry none).
    let pending_session = (!pending.session_id.is_empty()).then_some(pending.session_id.as_str());
    if pending.subject != subject
        || payload.session_id.as_deref().map(String::as_str) != pending_session
    {
        return Err(reject_with(
            doc,
            step_up_failure("auth/step-up/approve-response:subjectMismatch"),
        ));
    }
    // 4b. Authorize the signer. The gate (4/5) proves the proof VM == issuer;
    //     this ties that issuer to the step-up the relying party minted.
    if pending.approver_any {
        // delegated-any: no single bound approver. The issuer must meet the
        // maintainer's criterion — an admin whose contexts cover the subject's
        // (super-admin covers all). Expired approver entries can't ratify.
        let now = now_epoch();
        let issuer_entry = match get_acl_entry(&state.acl_ks, issuer).await {
            Ok(Some(e)) if vti_common::acl::entry_stands(&state.acl_ks, &e, now).await => e,
            _ => {
                return Err(reject_with(
                    doc,
                    step_up_failure("auth/step-up/approve-response:approverUnauthorized"),
                ));
            }
        };
        let subject_entry = match get_acl_entry(&state.acl_ks, subject).await {
            Ok(Some(e)) => e,
            _ => {
                return Err(reject_with(
                    doc,
                    step_up_failure("auth/step-up/approve-response:approverUnauthorized"),
                ));
            }
        };
        if !delegated_any_approver_covers(&issuer_entry, &subject_entry) {
            return Err(reject_with(
                doc,
                step_up_failure("auth/step-up/approve-response:approverUnauthorized"),
            ));
        }
    } else {
        // self / delegated: the relying party elevates only for the approver it
        // addressed the request to — the subject itself (self) or the delegated
        // approver recorded at mint. An in-flight record written before the
        // `approver` field existed has it empty → fall back to self.
        let authorized_signer = if pending.approver.is_empty() {
            subject
        } else {
            pending.approver.as_str()
        };
        if issuer != authorized_signer {
            return Err(reject_with(
                doc,
                step_up_failure("auth/step-up/approve-response:approverUnauthorized"),
            ));
        }
    }
    Ok(())
}

/// The `previewId` of the key-role plan a pending step-up is bound to, if it
/// is bound to one (`dids_step_up::PLAN_BINDING`).
fn plan_binding(pending: &PendingStepUp) -> Option<&str> {
    pending
        .bound_to
        .as_deref()
        .and_then(|b| b.strip_prefix(super::dids_step_up::PLAN_BINDING))
}

/// Handler for `auth/step-up/approve-response/0.7` and `0.8`.
///
/// Consumes the approver's ratification of a pending step-up and, on a verified
/// gate, elevates the *subject's* session `amr`/`acr` — or, for a step-up bound
/// to one operation, records the approval against it and elevates nothing.
/// Follows the spec's relying-party conformance rules; the bearer JWT (`auth`)
/// identifies the caller (the approver, who signs and submits the document as
/// itself), and the approve-response's gate (did-signed proof or webauthn
/// assertion) is the second factor.
///
/// Self **and** delegated: the document `issuer`/signer is the *approver*, which
/// is the subject in self step-up (`issuer == subject`) or a distinct party in
/// delegated step-up (`issuer == AclEntry.stepUp.approver`, recorded on the
/// pending step-up at mint). The gate is verified against the issuer key; the
/// issuer is authorized against the recorded approver before the subject's
/// session is elevated.
///
/// 0.8 is 0.7 with the approver's proof made for `authentication` (VTI-KEY-089,
/// VTI-KEY-234); both are served. 0.1–0.6 are no longer served. The `approverSigned` gate is never offered
/// by this VTA, so it is refused as `noGate` like any gate not offered.
///
/// The proof is settled before the pending step-up is consumed (0.7 consumer
/// item 1a), so a document refused for its proof leaves the challenge for the
/// approver's own answer.
pub(super) async fn handle_approve_response(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // 1. Parse the typed payload.
    let payload: approve_response::Payload = match read_payload(&doc) {
        Ok(p) => p,
        Err(e) => {
            return reject_with(
                &doc,
                RejectReason::MalformedRequest {
                    reason: format!("payload parse: {e}"),
                },
            );
        }
    };
    let subject = payload.subject.to_string();
    let challenge = payload.challenge.to_string();

    // 2. Signer self-consistency: the approver signs the document and submits it
    //    as itself, so the bearer caller MUST be the document `issuer`. Whether
    //    that issuer is the subject (self) or a distinct authorized approver
    //    (delegated) is decided in step 4b, once the consumed pending step-up
    //    tells us who the relying party addressed the request to. The proof VM
    //    is bound to `issuer` in the gate step (4/5).
    let Some(issuer) = doc.issuer.as_deref().map(str::to_string) else {
        return reject_with(
            &doc,
            step_up_failure("auth/step-up/approve-response:subjectMismatch"),
        );
    };
    if auth.did != issuer {
        return reject_with(
            &doc,
            RejectReason::PermissionDenied {
                reason: "the approve-response issuer must be the authenticated caller".to_string(),
            },
        );
    }

    // 2a. The proof, before anything is consulted (0.7 / 0.8 consumer item
    //     1a). A proof, when carried, must be the approver's own — made by the
    //     issuer for the relationship the version names (`assertionMethod` on
    //     0.7, `authentication` on 0.8). Only a `webauthn` approval may come
    //     without one: a `didSigned` answer's proof is its evidence, and a
    //     refusal is a statement the assertion could not make.
    let proved = doc.proof.is_some();
    let webauthn_approval = payload.decision == approve_response::PayloadDecision::Approved
        && matches!(
            payload.evidence,
            Some(approve_response::Evidence::Webauthn { .. })
        );
    if proved {
        if let Err(e) = verify_did_signed_gate(&doc, &issuer).await {
            return reject_with(&doc, gate_err_to_reject(e));
        }
    } else if !webauthn_approval {
        return reject_with(&doc, RejectReason::ProofRequired);
    }

    // 3. Authorize the signer against the pending step-up BEFORE consuming it
    //    (VTI-B180). An unproved `webauthn` approval passes step 2a with no
    //    signature checked yet, so a sender who knew a live challenge but was
    //    not its approver used to take the row and only then be refused —
    //    burning the real approver's step-up. Peek, refuse an unauthorized
    //    issuer with the row left in place, then consume; the checks are run
    //    again on the consumed record, which is what the rest of the handler
    //    acts on.
    if let Ok(Some(peeked)) = get_pending_step_up(&state.sessions_ks, &challenge).await
        && peeked.expires_at > now_epoch()
        && let Err(refused) =
            authorize_step_up_signer(state, &doc, &peeked, &subject, &payload, &issuer).await
    {
        return refused;
    }

    // 3a. Locate + consume the pending step-up by echoed challenge (single use).
    let pending = match consume_pending_step_up(&state.sessions_ks, &challenge, now_epoch()).await {
        Ok(ConsumeOutcome::Found(p)) => *p,
        Ok(ConsumeOutcome::NotFound) => {
            return reject_with(
                &doc,
                step_up_failure("auth/step-up/approve-response:challengeUnknown"),
            );
        }
        Ok(ConsumeOutcome::Expired) => {
            return reject_with(
                &doc,
                step_up_failure("auth/step-up/approve-response:challengeExpired"),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "step-up consume failed");
            return reject_with(
                &doc,
                RejectReason::InternalError {
                    reason: format!("step-up lookup: {e}"),
                },
            );
        }
    };
    if let Err(refused) =
        authorize_step_up_signer(state, &doc, &pending, &subject, &payload, &issuer).await
    {
        return refused;
    }
    let session_id = pending.session_id.clone();

    // 4. A `denied` decision is a signed refusal — its proof, by the
    //    approver/issuer key, was verified in 2a — so audit, and elevate
    //    nothing.
    if payload.decision == approve_response::PayloadDecision::Denied {
        // A refusal of a step-up bound to a key-role plan ends its hold
        // (`vta/dids/create/1.2`, *A step-up hold is a next step*, item 3).
        if let Some(preview_id) = plan_binding(&pending) {
            return super::dids_step_up::answer(
                state,
                &doc,
                &pending,
                preview_id,
                &issuer,
                &challenge,
                super::dids_step_up::Decision::Denied(payload.denied_reason.map(|r| r.to_string())),
            )
            .await;
        }
        audit!(
            "auth.step_up_denied",
            actor = &subject,
            resource = &session_id,
            outcome = "declined"
        );
        return success_response(
            &doc,
            json!({
                "status": "rejected",
                "reason": payload
                    .denied_reason
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "user declined".to_string()),
            }),
        );
    }

    // 5. Approved — verify exactly one cryptographic gate, bound to the
    //    *signer* (the issuer/approver), which is the subject in self mode and
    //    the authorized delegated approver otherwise.
    //
    // Conformance item 4 (0.5 spec): refuse a gate this relying party did not
    // offer *for this step-up*, before verifying it. `pending.acceptable_evidence`
    // is what mint actually advertised (`mint_pending_step_up`), which is no
    // longer both gates once the approver has an enrolled passkey — passkey-only
    // step-up (security decision): from that point `did-signed` is refused here
    // even though the cryptographic proof would verify, and an evidence kind
    // this binary does not recognise was never offered either.
    let evidence_kind = match payload.evidence.as_ref() {
        None | Some(approve_response::Evidence::DidSigned) => Some("did-signed"),
        Some(approve_response::Evidence::Webauthn { .. }) => Some("webauthn"),
        // `approverSigned` is never offered by this VTA.
        Some(_) => None,
    };
    if !evidence_kind.is_some_and(|k| pending.acceptable_evidence.iter().any(|e| e == k)) {
        return reject_with(
            &doc,
            step_up_failure("auth/step-up/approve-response:noGate"),
        );
    }
    let factor: &str = match payload.evidence.as_ref() {
        // The proof, verified in 2a, is the gate.
        None | Some(approve_response::Evidence::DidSigned) => "did",
        Some(approve_response::Evidence::Webauthn { assertion }) => {
            // The assertion is the gate, by a passkey of the issuer's own DID
            // (the approver, authorized above), with user verification. Any
            // proof beside it was verified in 2a.
            match verify_webauthn_gate(state, &issuer, &subject, &challenge, assertion).await {
                Ok(()) => "passkey",
                Err(reason) => return reject_with(&doc, reason),
            }
        }
        // `#[non_exhaustive]`: the registry can add an evidence kind after this
        // binary was built. This match *chooses which cryptographic gate to
        // verify*, so there is no safe fallthrough — landing on the did-signed
        // arm would check a gate the approver did not present, and report the
        // step-up as satisfied on evidence this VTA never understood. Refuse.
        // Unreachable in practice: `evidence_kind` is `None` for every such
        // kind, which the membership check above already refused with
        // `noGate` — kept for the match's exhaustiveness over a
        // `#[non_exhaustive]` enum, and refuses the same way if it is ever
        // reached.
        Some(_) => {
            return reject_with(
                &doc,
                step_up_failure("auth/step-up/approve-response:noGate"),
            );
        }
    };

    // 6. AAL ceiling/floor: elevate to the requested targetAcr, which MUST be
    //    ≤ the approver's grantedAcr (default aal2). Otherwise `acr_unsatisfied`.
    //    `grantedAcr` is the approver's claim, read only from a document the
    //    approver proved; an unproved `webauthn` answer demonstrates what a
    //    user-verified passkey does — aal2 — whatever it says (0.7 item 4a).
    let granted = if proved {
        payload.granted_acr.as_deref().unwrap_or("aal2")
    } else {
        "aal2"
    };
    let target = pending.target_acr.as_str();
    if acr_rank(target) > acr_rank(granted) {
        return reject_with(
            &doc,
            step_up_failure("auth/step-up/approve-response:acrUnsatisfied"),
        );
    }

    // 7a. A *bound* approval marks the operation it was taken for.
    //
    // This is what authorises the disclosure — not any elevation. The gate in
    // `persona::handle_disclosure_present` reads the preview's own
    // `approved_at` and never the session's `acr`, so the next `release:
    // stepUp` disclosure is refused however freshly the session authenticated:
    // its preview carries no approval. That is the whole of what "each time"
    // asks for, and it is why the binding is to the `previewId`.
    //
    // Marking a preview that is no longer there is not an error. An approval
    // can arrive after its preview expired or was consumed; the disclosure it
    // would have authorised is gone, the holder previews again, and the honest
    // response is to have changed nothing.
    //
    // A key-role plan is marked in its own store, never among persona
    // previews (CONVENTIONS §6.2).
    if let Some(preview_id) = plan_binding(&pending) {
        return super::dids_step_up::answer(
            state,
            &doc,
            &pending,
            preview_id,
            &issuer,
            &challenge,
            super::dids_step_up::Decision::Approved,
        )
        .await;
    }
    if let Some(preview_id) = pending.bound_to.as_deref() {
        let store = super::persona::store(state, auth);
        match store.approve_preview(preview_id).await {
            Ok(marked) => {
                audit!(
                    "persona.disclosure.step_up_approved",
                    actor = &pending.subject,
                    resource = preview_id,
                    outcome = if marked { "success" } else { "expired" }
                );
            }
            Err(e) => {
                return reject_with(
                    &doc,
                    RejectReason::InternalError {
                        reason: format!("record disclosure approval: {e}"),
                    },
                );
            }
        }

        // 7b. And it elevates NOTHING. An approval taken to disclose a card
        // number is not a reason to raise the session's assurance for
        // everything else it can reach: the acknowledgement is `recorded`.
        audit!(
            "auth.step_up.recorded",
            actor = &pending.subject,
            resource = preview_id,
            outcome = "success"
        );
        return success_response(&doc, json!({ "status": "recorded", "boundTo": preview_id }));
    }

    // 7. Elevate the session, conditional on the row as stored: one signed out
    //    while the approval was pending stays signed out rather than being
    //    written back elevated, and a concurrent change to it is not reverted.
    //
    // Bound the elevation. The window is what stops a single approval from
    // granting permanent aal2, on both transports:
    // - intrinsic-sender (DIDComm/TSP) reads `acr` straight off this row on
    //   every subsequent message, so `resolve_did_session` downgrades it back
    //   to aal1 once the deadline passes;
    // - REST's `StepUpAuth` reads this deadline directly, so a lapsed window
    //   fails the gate without the row needing to be rewritten.
    let acr_expires_at = now_epoch().saturating_add(STEP_UP_ELEVATION_TTL_SECS);
    let session = match update_session_with(&state.sessions_ks, &session_id, |session| {
        if !session.amr.iter().any(|m| m == factor) {
            session.amr.push(factor.to_string());
        }
        session.acr = target.to_string(); // ≤ granted, enforced above
        session.acr_expires_at = Some(acr_expires_at);
        true
    })
    .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return reject_with(
                &doc,
                step_up_failure("auth/step-up/approve-response:challengeUnknown"),
            );
        }
        Err(e) => {
            return reject_with(
                &doc,
                RejectReason::InternalError {
                    reason: format!("session update: {e}"),
                },
            );
        }
    };
    audit!(
        "auth.step_up",
        actor = &subject,
        resource = &session_id,
        outcome = "success"
    );

    // 8. Elevated ack with the updated session snapshot. The client refreshes
    //    to mint a new access token at the elevated acr (refresh preserves it).
    let issued_at = i64::try_from(session.created_at)
        .ok()
        .and_then(crate::clock::from_unix_secs)
        .map(crate::clock::rfc3339_offset)
        .unwrap_or_default();
    let expires_at = session
        .refresh_expires_at
        .and_then(|e| i64::try_from(e).ok())
        .and_then(crate::clock::from_unix_secs)
        .map(crate::clock::rfc3339_offset)
        .unwrap_or_default();
    success_response(
        &doc,
        json!({
            "status": "elevated",
            "session": {
                "id": session.session_id,
                "subject": session.did,
                "issuedAt": issued_at,
                "expiresAt": expires_at,
                "amr": session.amr,
                "acr": session.acr,
            },
        }),
    )
}

/// Target assurance level and lifetime for a minted step-up challenge.
pub(crate) const STEP_UP_TARGET_ACR: &str = "aal2";
pub(super) const STEP_UP_TTL_SECS: u64 = 300;
/// How long a step-up elevation stays in force on the elevated session, after
/// which the raised `acr` lapses back to `aal1`. Matches the REST access-token
/// lifetime so intrinsic-sender and REST callers see the same elevation window.
/// A caller that received approval retries immediately, so this is comfortably
/// long enough while keeping the standing grant short.
const STEP_UP_ELEVATION_TTL_SECS: u64 = 900; // 15m

/// The default step-up reason when the gated request carries no structured
/// authorization context (or one without a `summary`).
const DEFAULT_STEP_UP_REASON: &str = "this operation requires a stepped-up (AAL2) session";

/// Reverse-DNS `payload.ext` key (SPEC §4.5.1) under which the structured
/// authorization context rides in the approve-request. The mobile engine reads
/// the same key.
const EXT_KEY_AUTHZ_CONTEXT: &str = "org.openvtc.authorization-context";

/// `type` of the authorization context a `release: stepUp` disclosure carries.
///
/// The context is passed through to the approver's device untouched, and the
/// card that renders it discriminates on this member — the Cierge share ask
/// (`https://openvtc.org/cierge/authorization-context/0.1`) is the exemplar.
/// A context without one is a card the approver cannot choose.
const PERSONA_AUTHZ_CONTEXT_TYPE: &str = "https://openvtc.org/persona/authorization-context/0.1";

/// Pick the reason string + optional structured authorization context from a
/// gated request's payload. A request MAY carry a `payload.authorizationContext`
/// (e.g. a Cierge share/spend/tool ask); when it does, its human `summary`
/// becomes the reason so even a context-unaware renderer shows something
/// meaningful. Pure — unit-tested.
fn reason_and_context(payload: &Value) -> (&str, Option<&Value>) {
    let ctx = payload.get("authorizationContext");
    let reason = ctx
        .and_then(|c| c.get("summary"))
        .and_then(|s| s.as_str())
        .unwrap_or(DEFAULT_STEP_UP_REASON);
    (reason, ctx)
}

/// Load the VTA's keys for signing a step-up approve-request to `approver`
/// (`proofPurpose: authentication`, VTI-KEY-106): its operational key
/// ([`super::load_operational_secret`], the same key task-consent requests are
/// signed with), with its ML-DSA key where the approver needs that proof too
/// ([`super::own_prompt_keys`]). Logs the failure and flattens the error to
/// `Err(())` for the gate surfaces' internal-error mapping.
async fn load_step_up_signers(
    state: &AppState,
    vta_did: &str,
    approver: &str,
) -> Result<Vec<Secret>, ()> {
    let signers = match super::load_operational_secret(state, vta_did, "step-up").await {
        Ok(classical) => super::own_prompt_keys(state, classical, Some(approver)).await,
        Err(e) => Err(e),
    };
    signers.map_err(|e| {
        tracing::error!(error = %e, "failed to load VTA issuer key for step-up approve-request");
    })
}

/// Whether `did` already has at least one enrolled passkey verification
/// method ([`operations::passkey_vms`](crate::operations::passkey_vms)'s
/// enrolment ceremony).
///
/// Read from `did`'s own locally-stored WebVH document (`webvh_ks`) — the
/// same source `list_passkeys` reads — rather than the generic DID resolver:
/// passkeys are enrolled only on DIDs this VTA manages, so the local log is
/// authoritative here, and it is cheaper than a resolve. A DID this VTA does
/// not manage (unknown to the local store) has none by definition.
///
/// Drives passkey-only step-up (security decision): once true for the
/// approver a step-up will be answered by, `mint_pending_step_up` stops
/// offering `did-signed` and `handle_approve_response` stops accepting it.
///
/// Only a method that meets `did`'s `[webauthn.require]` counts
/// ([`has_qualifying_passkey_vm`](crate::operations::passkey_requirement::has_qualifying_passkey_vm)):
/// a subject whose passkeys all fall below its requirement — or whose
/// attestation records were lost to a restore — gets the gates of a subject
/// with none, instead of a `webauthn`-only offer it cannot answer.
#[cfg(feature = "webvh")]
pub(super) async fn subject_has_passkey(state: &AppState, did: &str) -> bool {
    crate::operations::passkey_requirement::has_qualifying_passkey_vm(
        &crate::operations::passkey_requirement::PasskeyRequirementDeps::of(state).await,
        did,
    )
    .await
}

#[cfg(not(feature = "webvh"))]
pub(super) async fn subject_has_passkey(_state: &AppState, _did: &str) -> bool {
    false // no webvh document, so no passkey VM either.
}

/// Mint a pending step-up and build the **signed**
/// `auth/step-up/approve-request/0.5` document the AAL1 caller hands to its
/// approver (wallet / VTA) — the version the did-hosting RP and vtc-service
/// mint too, so an approver speaks one request whoever asks. Over 0.2 that is
/// `acceptableEvidence` → a required `accepts` and `ttl` → `ttlSeconds`; the
/// payload is built through the generated type, so the request this VTA signs
/// is one the specification admits.
///
/// A fresh challenge is bound server-side to the caller's
/// `{session_id, subject, targetAcr=aal2, accepts}` via the
/// pending-step-up store; the approver's `approve-response` is later consumed by
/// [`handle_approve_response`]. One caller: [`initiate_self_step_up`], reached
/// from the gate's `requireStepUp` disposition — the two floor-driven wrappers
/// that used to share it are gone.
///
/// The document carries the spec's REQUIRED Data-Integrity proof
/// (`eddsa-jcs-2022`, `authentication`), signed with `secret` — the VTA's
/// `{vta_did}#key-0` issuer key — so the `reason` a human reads is attributable
/// to this VTA and the request is retainable evidence of what was asked (see
/// the module doc). Signing happens *last*, over the complete document
/// (including `recipient` and `payload.ext`).
///
/// Returns the approve-request document, or `Err(())` if the pending step-up
/// could not be persisted or the document could not be signed (the caller maps
/// that to a 5xx / internal-error reject).
async fn mint_pending_step_up(
    sessions_ks: &KeyspaceHandle,
    vta_did: &str,
    signers: &[Secret],
    subject: &str,
    recipient: &str,
    approver_any: bool,
    session_id: &str,
    reason: &str,
    // Optional structured context describing *what* is being authorized, shown
    // to the approver's device verbatim (e.g. a Cierge cross-domain share /
    // spend / tool ask). Embedded under the spec's `payload.ext` extension map
    // (the payload is `deny_unknown_fields`, so a bespoke top-level field would
    // break every typed consumer). `None` leaves the payload byte-identical to
    // the reason-only form.
    authorization_context: Option<&Value>,
    // The single operation this approval authorises, when it authorises one
    // rather than elevating the session. `None` is the ordinary session
    // step-up. See `PendingStepUp::bound_to`.
    bound_to: Option<&str>,
    // Passkey-only step-up (security decision): whether the approver this
    // request will be answered by already has an enrolled passkey
    // verification method ([`subject_has_passkey`]). When it does,
    // `did-signed` is dropped from the offer below and
    // `handle_approve_response` refuses it (`noGate`) even if a stale
    // client sends it anyway. A subject with no passkey keeps both gates.
    approver_has_passkey: bool,
) -> Result<Value, ()> {
    // The *stored* pending record keeps the kebab canonical form
    // (`did-signed`) that `vti_common::auth::step_up` documents — it's internal
    // state, not wire. The wire spelling is camelCase (`didSigned`).
    let (acceptable, acceptable_wire) = if approver_has_passkey {
        (vec!["webauthn".to_string()], vec!["webauthn".to_string()])
    } else {
        (
            vec!["did-signed".to_string(), "webauthn".to_string()],
            vec!["didSigned".to_string(), "webauthn".to_string()],
        )
    };

    let challenge = fresh_challenge();

    let mut pending = new_pending_step_up(
        challenge.clone(),
        session_id,
        subject,
        // The authorized signer of the eventual approve-response: the subject
        // itself for `self`, or the delegated approver the request is addressed
        // to. Empty for `delegated-any` (authorization is by criterion, not a
        // bound approver — `approver_any` selects that path).
        recipient,
        approver_any,
        STEP_UP_TARGET_ACR,
        acceptable.clone(),
        STEP_UP_TTL_SECS,
    );
    pending.bound_to = bound_to.map(str::to_string);
    if let Err(e) = store_pending_step_up(sessions_ks, &pending).await {
        tracing::error!(error = %e, "failed to persist pending step-up");
        return Err(());
    }

    let payload = match approve_request_payload(
        subject,
        session_id,
        &challenge,
        reason,
        &acceptable_wire,
    ) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "step-up approve-request does not conform to its specification");
            return Err(());
        }
    };
    let mut doc = json!({
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "type": STEP_UP_APPROVE_REQUEST_TYPE,
        "issuer": vta_did,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    });
    // Address the request to the approver for `self`/`delegated`; `delegated-any`
    // has no single recipient (any qualifying admin may ratify), so the field is
    // omitted and the carried request is relayed to an eligible approver.
    if !approver_any && !recipient.is_empty() {
        doc["recipient"] = json!(recipient);
    }
    // Carry the structured authorization context when the gated op supplied one,
    // under a reverse-DNS-namespaced `ext` key (SPEC §4.5.1) so the payload stays
    // spec-valid for `deny_unknown_fields` typed consumers (e.g. the mobile
    // engine's `parse_step_up_request`).
    if let Some(ctx) = authorization_context {
        doc["payload"]["ext"] = json!({ EXT_KEY_AUTHZ_CONTEXT: ctx });
    }
    // Sign the complete document (spec: proof REQUIRED) — same pattern as
    // `consent_request::mint_signed_requests`. Every proof's verificationMethod
    // resolves under the VTA DID, so issuer DID == proof VM DID.
    if !super::sign_prompt_with(signers, &mut doc).await {
        tracing::error!("failed to sign step-up approve-request");
        return Err(());
    }
    Ok(doc)
}

/// A fresh step-up challenge: 256 bits of entropy (two UUIDv4s, 244 random) —
/// comfortably over the spec's ≥128-bit / ≥16-char minimum, base64url.
pub(super) fn fresh_challenge() -> String {
    let mut raw = Vec::with_capacity(32);
    raw.extend_from_slice(Uuid::new_v4().as_bytes());
    raw.extend_from_slice(Uuid::new_v4().as_bytes());
    general_purpose::URL_SAFE_NO_PAD.encode(&raw)
}

/// Trust Task `type` of a step-up approve-request, from the generated module
/// the payload is built with.
///
/// This is the **document's** type, and only that. It is no longer the DIDComm
/// message type: that is `trust_tasks_didcomm::ENVELOPE_TYPE`, and naming this
/// one there is precisely the defect fixed in this change. `mint_pending_step_up`
/// now reads the constant instead of repeating the literal, so the document and
/// this name cannot drift apart — which is why the gate came off, the mint site
/// not being DIDComm-specific.
#[allow(deprecated)] // 0.5 is what approvers accept; 0.6 differs only in its framework version
const STEP_UP_APPROVE_REQUEST_TYPE: &str =
    <approve_request::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The approve-request payload, built as JSON and read back through the
/// generated type's schema check — the same shape as vtc-service's
/// `approve_request_payload`. `sessionId` is present: this is a session
/// step-up, whose response echoes it (`handle_approve_response`).
#[allow(deprecated)] // 0.5 is what approvers accept; 0.6 differs only in its framework version
fn approve_request_payload(
    subject: &str,
    session_id: &str,
    challenge: &str,
    reason: &str,
    accepts: &[String],
) -> Result<approve_request::Payload, String> {
    let value = json!({
        "subject": subject,
        "sessionId": session_id,
        "challenge": challenge,
        "reason": reason,
        "targetAcr": STEP_UP_TARGET_ACR,
        "accepts": accepts,
        "ttlSeconds": STEP_UP_TTL_SECS,
    });
    vta_sdk::schema_cache::check_payload::<approve_request::Payload>(&value)
        .map_err(|e| e.to_string())?;
    serde_json::from_value(value).map_err(|e| e.to_string())
}

/// How long [`approver_mediator`] will wait to read an approver's DID document
/// before giving up on the push. Deliberately short: the caller is on a request
/// path and the push is an enhancement, so the cost of waiting is paid by an
/// operation that would have succeeded anyway. The resolver caches, so this is
/// the first-contact cost per approver, not a per-push one.
// Fully qualified: the `Duration` import above is `didcomm`-gated, while this
// bound applies to route resolution in every build.
const ROUTE_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Pure route selection for a delegated push: given the approver DID, whatever
/// mediator its DID document advertises, and the VTA's configured mediator,
/// pick the mediator to forward through.
///
/// DID-driven, and the two arms are not interchangeable:
///
/// - A `did:key` approver (the v1 mobile holder) **cannot** advertise a service,
///   so it routes through the VTA's own (shared) mediator — the holder registers
///   its `did:key` there and picks the message up from the same queue.
/// - Any other DID (`did:webvh`, `did:peer`, `did:web`) advertises its own
///   mediator, and that is the only mediator it is registered with. It routes
///   there or nowhere.
///
/// A routable approver therefore **never** falls back to the configured
/// mediator: forwarding to a mediator the approver is not registered with does
/// not reach them, and it spends a slot of the VTA's own sender-queue allowance
/// to do nothing — the shared-fate shape behind the queue-cap failure. `None`
/// means the relay fallback applies, which is the honest outcome.
fn route_for(
    approver_did: &str,
    advertised: Option<&str>,
    configured: Option<&str>,
) -> Option<String> {
    let chosen = if approver_did.starts_with("did:key:") {
        configured
    } else {
        advertised
    };
    chosen.filter(|m| !m.is_empty()).map(str::to_string)
}

/// Route selection for a delegated push, resolving the approver's DID document
/// when the approver is one that can advertise its own mediator.
///
/// Resolution goes through the caller-supplied shared [`DIDCacheClient`] rather
/// than a fresh resolver, so a push does not add an uncached round trip per
/// call site.
///
/// A resolution failure and a document with no `DIDCommMessaging` service both
/// yield `None` — the push is skipped and the relay fallback applies — but they
/// are logged apart, because the first is our problem and the second is the
/// approver's.
///
/// The resolution is **bounded** by [`ROUTE_RESOLVE_TIMEOUT`]. Every caller
/// awaits this inline on a request path, while the push it gates is documented
/// as best-effort and never a hard dependency — so an approver whose DID host
/// is slow or down must not hold the caller's response open. On timeout the
/// push is skipped exactly as any other no-route case.
pub(super) async fn approver_mediator(
    approver_did: &str,
    configured: Option<&str>,
    resolver: Option<&DIDCacheClient>,
) -> Option<String> {
    if approver_did.starts_with("did:key:") {
        return route_for(approver_did, None, configured);
    }

    let Some(resolver) = resolver else {
        tracing::debug!(
            approver = %approver_did,
            "no DID resolver on this node; cannot read the approver's advertised mediator"
        );
        return None;
    };

    let resolve = vta_sdk::session::resolve_mediator_did_with_resolver(approver_did, resolver);
    let advertised = match tokio::time::timeout(ROUTE_RESOLVE_TIMEOUT, resolve).await {
        Ok(Ok(Some(m))) => Some(m),
        Ok(Ok(None)) => {
            tracing::debug!(
                approver = %approver_did,
                "approver advertises no DIDCommMessaging service; relay fallback applies"
            );
            None
        }
        Ok(Err(e)) => {
            tracing::warn!(
                error = %e, approver = %approver_did,
                "could not resolve the approver's DID document to find its mediator; \
                 relay fallback applies"
            );
            None
        }
        Err(_) => {
            tracing::warn!(
                approver = %approver_did,
                timeout_secs = ROUTE_RESOLVE_TIMEOUT.as_secs(),
                "timed out resolving the approver's DID document to find its mediator; \
                 relay fallback applies"
            );
            None
        }
    };

    route_for(approver_did, advertised.as_deref(), configured)
}

/// What became of a push to a device ([`push_to_device`]).
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(super) enum DevicePush {
    /// Queued durably; the push engine now owns delivery and escalation.
    Queued { push: String, mediator: String },
    /// No mediator route to the recipient ([`approver_mediator`]); nothing was
    /// sent, and the relay copy is the only way it learns of the document.
    NoRoute { configured_mediator: Option<String> },
    /// A route, but the push engine would not queue it (no transport both sides
    /// speak, or messaging down); logged by [`push_to_device`].
    Refused,
}

/// Push a signed Trust Task document to a device — an approver, a requester —
/// durably, then ring its doorbell.
///
/// The route decision is unchanged: [`approver_mediator`] still decides
/// whether the recipient can be reached at all, and a routable DID is never
/// sent through a mediator it is not registered with. Delivery is the push
/// engine's (`crate::messaging::push`, over `vti_common::trust_task_push`): the
/// transport both sides speak — TSP first for a device recently seen on it
/// (`tsp_reach`) — durably queued, and escalated to the next transport when an
/// attempt produces no evidence of collection. The document is carried
/// unchanged on every attempt, so the recipient deduplicates by its `id`.
///
/// The doorbell rings once, when the first attempt is queued: a backgrounded
/// device is roused to collect whatever is waiting, and a later escalation
/// finds it awake or not at all.
///
/// Best-effort for the caller: every push here has a relay copy in the task's
/// own answer, so nothing that goes wrong here fails the task.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(super) async fn push_to_device(
    state: &AppState,
    recipient: &str,
    document: &Value,
    deliver_by: Duration,
) -> DevicePush {
    push_to_device_with(state, recipient, document, deliver_by, true).await
}

/// [`push_to_device`], ringing the doorbell only when `wake`. A document whose
/// specification asks the sender not to wake the device itself
/// (`rooms/keys/changed/0.1` Producer item 5: the waiting document is what the
/// recipient's mediator wakes it for) is pushed the same way, without one.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(super) async fn push_to_device_with(
    state: &AppState,
    recipient: &str,
    document: &Value,
    deliver_by: Duration,
    #[cfg_attr(not(feature = "didcomm"), allow(unused))] wake: bool,
) -> DevicePush {
    // Cloned out so the config read-lock is released before the route decision:
    // resolving a routable recipient's DID document is network I/O, and holding
    // the lock across it stalls every config writer for that long.
    let configured_mediator = {
        let cfg = state.config.read().await;
        cfg.messaging.as_ref().map(|m| m.mediator_did.clone())
    };
    let Some(mediator) = approver_mediator(
        recipient,
        configured_mediator.as_deref(),
        state.did_resolver.as_ref(),
    )
    .await
    else {
        return DevicePush::NoRoute {
            configured_mediator,
        };
    };

    let push = match crate::messaging::push::push_trust_task(
        state,
        recipient,
        document.clone(),
        deliver_by,
    )
    .await
    {
        Ok(push) => push,
        Err(e) => {
            tracing::warn!(
                error = %e,
                recipient = %vta_sdk::untrusted_text::sanitize_display(recipient),
                mediator = %vta_sdk::untrusted_text::sanitize_display(&mediator),
                "could not queue the push to the device; relay fallback applies"
            );
            return DevicePush::Refused;
        }
    };

    // Ring the doorbell so a backgrounded device rouses now rather than on its
    // next voluntary pickup. Contentless by design — the wake says only "you
    // have mail", never what the task is or who is asking.
    #[cfg(feature = "didcomm")]
    if wake {
        trigger_gateway_wake(state, recipient, &mediator, &push).await;
    }
    DevicePush::Queued { push, mediator }
}

/// Best-effort proactive delivery of a delegated step-up approve-request to the
/// approver's device ([`push_to_device`]). No-op for self-approval
/// (`recipient == caller`). Failures are swallowed — the `403`/reject still
/// carries the approve-request as a relay fallback, so the push is an
/// enhancement, never a hard dependency.
async fn maybe_push_step_up(
    state: &AppState,
    recipient: &str,
    caller_did: &str,
    #[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(unused))]
    approve_request: &Value,
) {
    if recipient == caller_did {
        return; // self mode — the caller satisfies its own step-up.
    }
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    match push_to_device(
        state,
        recipient,
        approve_request,
        Duration::from_secs(STEP_UP_TTL_SECS),
    )
    .await
    {
        DevicePush::Queued { push, mediator } => tracing::info!(
            approver = %vta_sdk::untrusted_text::sanitize_display(recipient),
            mediator = %vta_sdk::untrusted_text::sanitize_display(&mediator),
            push = %push,
            "delegated step-up approve-request queued for the approver"
        ),
        DevicePush::NoRoute { .. } => tracing::debug!(
            approver = %vta_sdk::untrusted_text::sanitize_display(recipient),
            "no mediator route for delegated approver; relying on the relay fallback"
        ),
        DevicePush::Refused => {}
    }
}

/// The unsigned `push/wake/0.2` request [`trigger_gateway_wake`] signs and
/// sends: `id`, `issuedAt`, `issuer` (this VTA), `recipient` (the gateway).
#[cfg(feature = "didcomm")]
pub(crate) fn push_wake_document(
    vta_did: Option<&str>,
    gateway: &str,
    handle: &str,
    approver_mediator: &str,
) -> serde_json::Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/push/wake/0.2",
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": vta_did,
        "recipient": gateway,
        "payload": {
            "handle": handle,
            "v": 1,
            "mediator": approver_mediator,
            "urgency": "interactive",
        },
    })
}

/// Ring the device's doorbell for push `push` (spawned, best-effort).
///
/// **The ACL wake channel first**: where the recipient's ACL `DeviceBinding`
/// carries one (set via `device/set-wake`), send a `push/wake` to its push
/// gateway over DIDComm — a contentless doorbell telling the device to connect
/// to `approver_mediator` and drain the queued document. The document carries
/// this VTA's Data Integrity proof (`proofPurpose: authentication`), which is
/// what identifies it to the gateway as a party on the handle's allowlist
/// (provisioned at set-wake). A URL gateway is the HTTPS path (follow-up).
///
/// **With none**, ask the recipient's own mediator to ring it
/// (`messaging/wake/request/0.1`, design C of #2663; VTI-TRN-070 – 074,
/// VTI-APV-024): once per push, naming the first attempt's stored id, never
/// re-ringing a pending request ([`crate::messaging::mediator_wake`]). A
/// mediator that does not serve the task leaves today's behaviour: the device
/// collects on its next connection.
#[cfg(feature = "didcomm")]
pub(super) async fn trigger_gateway_wake(
    state: &AppState,
    recipient: &str,
    approver_mediator: &str,
    push: &str,
) {
    let wake = match get_acl_entry(&state.acl_ks, recipient).await {
        Ok(Some(entry)) => entry.device.and_then(|d| d.wake),
        _ => None,
    };
    let Some(wake) = wake else {
        crate::messaging::mediator_wake::request_wake(state, recipient, approver_mediator, push);
        return;
    };
    if !wake.gateway.starts_with("did:") {
        return; // URL gateway → HTTPS path (follow-up).
    }
    let vta_did = state.config.read().await.vta_did.clone();
    let mut wake_doc = push_wake_document(
        vta_did.as_deref(),
        &wake.gateway,
        &wake.handle,
        approver_mediator,
    );
    let state = state.clone();
    let gateway = wake.gateway.clone();
    let approver = recipient.to_string();
    tokio::spawn(async move {
        // Signed here: signing may wait for the gateway's DID document, and the
        // next approver's push must not wait with it.
        if !super::sign_outbound_request(&state, &mut wake_doc).await {
            tracing::warn!(gateway = %gateway, "push/wake not sent: it could not be signed");
            return;
        }
        match state
            .didcomm_bridge
            .send_and_wait(
                &gateway,
                TRUST_TASK_ENVELOPE_TYPE,
                wake_doc,
                TRUST_TASK_ENVELOPE_TYPE,
                vta_sdk::protocols::PROBLEM_REPORT_TYPE,
                15,
            )
            .await
        {
            Ok(reply) => {
                crate::operations::proof_set_peers::learn_from_unverified_reply(
                    &state.service_state_ks,
                    state.did_resolver.as_ref(),
                    &gateway,
                    &reply.body,
                )
                .await;
                match wake_reply_status(&reply.body) {
                    Some(push_wake::ResponseStatus::TokenUnregistered) => tracing::warn!(
                        gateway = %gateway, approver = %approver,
                        "push/wake: gateway reports tokenUnregistered — dead platform token, \
                         handle dropped; mediator queue + pickup fallback applies"
                    ),
                    Some(push_wake::ResponseStatus::Delivered) => {
                        tracing::info!(gateway = %gateway, approver = %approver, "push/wake delivered by gateway")
                    }
                    // `#[non_exhaustive]`: the registry can add a status after this
                    // binary was built. Named separately from `None` because the two
                    // say different things — `None` is "no status we could read at
                    // all", this is "a status we read but do not know", and only the
                    // second is worth an operator's attention. Either way the
                    // mediator queue and pickup fallback still apply, so wake stays
                    // best-effort rather than failing.
                    Some(other) => tracing::warn!(
                        gateway = %gateway, approver = %approver, status = ?other,
                        "push/wake: gateway returned a status this build does not know; \
                         treating as sent — mediator queue + pickup fallback applies"
                    ),
                    None => tracing::info!(
                        gateway = %gateway, approver = %approver,
                        "push/wake sent to gateway (no recognizable 0.2 response status)"
                    ),
                }
            }
            Err(e) => tracing::warn!(
                error = %e, gateway = %gateway, approver = %approver,
                "push/wake to gateway failed (best-effort)"
            ),
        }
    });
}

/// Extract the `push/wake/0.2#response` status from the gateway's reply — the
/// DIDComm envelope body is the Trust Task response document, so the status
/// lives at `payload.status`. Returns `None` when the reply carries no
/// recognizable 0.2 status; that includes the retired 0.1 kebab-case
/// `token-unregistered`, which the 0.2 clean cutover no longer accepts.
#[cfg(feature = "didcomm")]
fn wake_reply_status(envelope_body: &Value) -> Option<push_wake::ResponseStatus> {
    envelope_body
        .pointer("/payload/status")
        .and_then(|s| serde_json::from_value(s.clone()).ok())
}

/// Initiate a **self-approve** step-up for a task the Policy Decision Point
/// decided requires it (a rule's `requireStepUp`). Mints a `PendingStepUp`
/// whose approver is the subject itself and rejects the task with the
/// `approve-request` — the caller elevates their own session (via a stronger
/// factor) and re-submits.
///
/// This is the only way a step-up is initiated. It replaced `require_step_up`,
/// which resolved an approver from the `[auth.step_up]` floors and could
/// therefore address the request to a third party. Someone-else-approves is the
/// consent flow's job (`requireConsent` + an approver set), which carries a
/// threshold, re-checks at consume time that the approvers are still
/// authorized, and shows the human a signed statement of the effects —
/// none of which a delegated step-up floor ever did.
/// Ask the holder to approve **one disclosure**, and return the refusal that
/// says so.
///
/// Distinct from [`initiate_self_step_up`] in the one way that matters: the
/// pending record is bound to the `previewId`, so the approval it yields marks
/// that preview. The gate reads the mark, never the session's `acr` — which is
/// what keeps "each time" from meaning "once per login". See
/// `PendingStepUp::bound_to`.
///
/// The approver's device is shown *what would leave* — the verifier, the claim
/// types, the purpose the verifier gave — because an approval prompt that says
/// only "approve a disclosure?" is one a person learns to answer yes to. Values
/// are deliberately absent: this document travels to a second device, and the
/// approver is being asked to authorise a release, not shown its contents.
pub(super) async fn initiate_disclosure_step_up(
    state: &AppState,
    auth: &AuthClaims,
    preview_id: &str,
    verifier_did: &str,
    purpose: Option<&str>,
    claim_types: &[String],
) -> Result<Value, RejectReason> {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_default();
    let signers = match load_step_up_signers(state, &vta_did, &auth.did).await {
        Ok(s) => s,
        Err(()) => {
            return Err(RejectReason::InternalError {
                reason: "failed to initiate step-up".to_string(),
            });
        }
    };

    let reason = format!(
        "Approve disclosing {} to {verifier_did}",
        match claim_types.len() {
            1 => "1 attribute".to_string(),
            n => format!("{n} attributes"),
        }
    );
    // The shape an approver's card already knows how to render:
    // `{type, summary, risk, action}`, with the specifics under `action` keyed
    // by `kind`. The first version of this emitted a flat bag of members with
    // no `type`, which a native layer that discriminates on `type` cannot pick
    // a card for — so the context that exists to show the approver what would
    // leave would have shown them nothing.
    //
    // `summary` is the same string as `reason` on purpose, not by coincidence:
    // `reason_and_context` reads `summary` back out as the reason for any
    // context that carries one, so two different sentences here would put two
    // different accounts of the same act in one document.
    let mut action = json!({
        "kind": "disclose",
        "previewId": preview_id,
        "verifierDid": verifier_did,
        "claimTypes": claim_types,
    });
    if let Some(p) = purpose {
        action["purpose"] = json!(p);
    }
    let context = json!({
        "type": PERSONA_AUTHZ_CONTEXT_TYPE,
        "summary": reason,
        // Every disclosure that reaches this gate is one the claim-type
        // registry marked `release: stepUp`. That is what `high` means here —
        // it is the registry's judgement restated, not a fresh one.
        "risk": "high",
        "action": action,
    });

    let approver_has_passkey = subject_has_passkey(state, &auth.did).await;
    match mint_pending_step_up(
        &state.sessions_ks,
        &vta_did,
        &signers,
        &auth.did,
        &auth.did, // the holder approves their own disclosure
        false,
        &auth.session_id,
        &reason,
        Some(&context),
        Some(preview_id),
        approver_has_passkey,
    )
    .await
    {
        Ok(approve_request) => {
            maybe_push_step_up(state, &auth.did, &auth.did, &approve_request).await;
            Ok(json!({
                "previewId": preview_id,
                // The preview is still there. This refusal is retryable in the
                // strong sense: the same preview, once approved.
                "previewRetained": true,
                "approveRequest": approve_request,
                "expects": disclosure_step_up_expects(),
            }))
        }
        Err(()) => Err(RejectReason::InternalError {
            reason: "failed to initiate step-up for disclosure".to_string(),
        }),
    }
}

/// The approve-response versions a disclosure step-up refusal says it accepts,
/// as `trust-task-next-step` `expects` entries: 0.7, and 0.8 beside it.
///
/// approve-response/0.8 consumer item 6a, VTI-KEY-089: the entries are
/// alternatives. Without 0.8 named, a wallet whose key signs only for
/// `authentication` — a holder at key level 2 or 3 — falls back to 0.7, which
/// it cannot sign, and is shut out of the disclosure. 0.7 stays so a wallet
/// that speaks only 0.7 can still answer. The approve-request itself is
/// `approveRequest`, beside this list, so no entry repeats it as a `hint`.
fn disclosure_step_up_expects() -> Value {
    let reason = "a step-up bound to this disclosure's preview is required";
    json!([{
        "typeUri": <approve_response::Payload as trust_tasks_rs::Payload>::TYPE_URI,
        "reason": reason,
    }, {
        "typeUri": <approve_response_v0_8::Payload as trust_tasks_rs::Payload>::TYPE_URI,
        "reason": reason,
    }])
}

pub(super) async fn initiate_self_step_up(
    state: &AppState,
    auth: &AuthClaims,
    payload: &Value,
) -> RejectReason {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_default();
    let (reason, authorization_context) = reason_and_context(payload);
    let signers = match load_step_up_signers(state, &vta_did, &auth.did).await {
        Ok(s) => s,
        Err(()) => {
            return RejectReason::InternalError {
                reason: "failed to initiate step-up".to_string(),
            };
        }
    };
    let approver_has_passkey = subject_has_passkey(state, &auth.did).await;
    match mint_pending_step_up(
        &state.sessions_ks,
        &vta_did,
        &signers,
        &auth.did,
        &auth.did, // self-approve: the subject is its own approver
        false,
        &auth.session_id,
        reason,
        authorization_context,
        None,
        approver_has_passkey,
    )
    .await
    {
        Ok(approve_request) => {
            maybe_push_step_up(state, &auth.did, &auth.did, &approve_request).await;
            RejectReason::TaskFailed {
                reason: "auth:step_up_required".to_string(),
                details: Some(json!({
                    "requiredAcr": STEP_UP_TARGET_ACR,
                    "approveRequest": approve_request,
                })),
            }
        }
        Err(()) => RejectReason::InternalError {
            reason: "failed to initiate step-up".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_data_integrity::DataIntegrityProof;
    use affinidi_data_integrity::crypto_suites::CryptoSuite;
    use affinidi_data_integrity::prepare_sign_input;
    use ed25519_dalek::{Signer, SigningKey};
    use multibase::Base;
    use serde_json::json;

    #[cfg(feature = "didcomm")]
    #[test]
    fn wake_reply_status_parses_camel_case_token_unregistered() {
        // push/wake/0.2 renamed the status value `token-unregistered` →
        // `tokenUnregistered` (the only wire-visible 0.1→0.2 change).
        let reply = json!({
            "type": "https://trusttasks.org/spec/push/wake/0.2#response",
            "payload": { "status": "tokenUnregistered" },
        });
        assert_eq!(
            wake_reply_status(&reply),
            Some(push_wake::ResponseStatus::TokenUnregistered)
        );
    }

    #[cfg(feature = "didcomm")]
    #[test]
    fn wake_reply_status_parses_delivered() {
        let reply = json!({
            "type": "https://trusttasks.org/spec/push/wake/0.2#response",
            "payload": { "status": "delivered" },
        });
        assert_eq!(
            wake_reply_status(&reply),
            Some(push_wake::ResponseStatus::Delivered)
        );
    }

    #[cfg(feature = "didcomm")]
    #[test]
    fn wake_reply_status_rejects_retired_kebab_case_and_junk() {
        // Clean cutover: the 0.1 kebab-case value is NOT accepted.
        let legacy = json!({ "payload": { "status": "token-unregistered" } });
        assert_eq!(wake_reply_status(&legacy), None);
        // Missing / malformed payloads degrade to None (best-effort logging).
        assert_eq!(wake_reply_status(&json!({})), None);
        assert_eq!(wake_reply_status(&json!({ "payload": {} })), None);
    }

    #[test]
    fn approver_mediator_routes_did_key_to_configured_mediator() {
        // did:key cannot advertise a service, so it routes through the shared
        // (VTA-configured) mediator — where the holder registered it.
        assert_eq!(
            route_for("did:key:z6MkApprover", None, Some("did:web:mediator")),
            Some("did:web:mediator".to_string())
        );
        // No (or empty) configured mediator → no route (relay fallback).
        assert_eq!(route_for("did:key:z6MkApprover", None, None), None);
        assert_eq!(route_for("did:key:z6MkApprover", None, Some("")), None);
        // What a did:key advertises is irrelevant — it cannot advertise.
        assert_eq!(
            route_for(
                "did:key:z6MkApprover",
                Some("did:web:other"),
                Some("did:web:mediator")
            ),
            Some("did:web:mediator".to_string())
        );
    }

    #[test]
    fn approver_mediator_routes_a_routable_did_to_its_own_mediator() {
        // The regression Keyring hit (KR-26/VTI-26): a did:webvh or did:peer
        // approver used to yield `None` unconditionally, so it was never pushed
        // to and never woken. It now routes to the mediator it advertises.
        assert_eq!(
            route_for(
                "did:webvh:scid:host:approver",
                Some("did:web:their-mediator"),
                Some("did:web:ours"),
            ),
            Some("did:web:their-mediator".to_string())
        );
        assert_eq!(
            route_for("did:peer:2.Ez6Mk", Some("did:web:their-mediator"), None),
            Some("did:web:their-mediator".to_string())
        );
    }

    #[test]
    fn a_routable_approver_never_falls_back_to_our_mediator() {
        // Forwarding to a mediator the approver is not registered with does not
        // reach them, and spends a slot of our own sender-queue allowance to do
        // nothing. `None` (relay fallback) is the honest answer.
        assert_eq!(
            route_for("did:webvh:scid:host:approver", None, Some("did:web:ours")),
            None
        );
        assert_eq!(
            route_for("did:peer:2.Ez6Mk", Some(""), Some("did:web:ours")),
            None
        );
    }

    /// The minted approve-request is well-formed, signed, and bound to a
    /// pending step-up the matching approve-response can consume.
    ///
    /// This drove `issue_step_up_challenge` — the REST `403`-shaping wrapper —
    /// until the extractor that called it was retired with the config floors.
    /// The 403 shape is now `AppError::ApprovalRequired`'s, covered where that
    /// lives; what is specific to step-up, and what this keeps, is the document
    /// and the pending record behind it.
    #[tokio::test]
    async fn minting_a_step_up_binds_a_pending_and_signs_the_request() {
        use vti_common::auth::step_up::get_pending_step_up;
        use vti_common::config::StoreConfig;
        use vti_common::store::Store;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::SESSIONS).unwrap();

        // A did:key issuer so the minted proof can be verified end-to-end with
        // the same shared verifier the gates use (did:key resolves locally).
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let (vta_did, mb) = did_key(&sk);
        let secret = issuer_secret(&sk, &format!("{vta_did}#{mb}"));

        let v = json!({
            "approveRequest": mint_pending_step_up(
                &ks,
                &vta_did,
                std::slice::from_ref(&secret),
                "did:key:zHolder",
                // self-approval: recipient == subject
                "did:key:zHolder",
                false,
                "sess-9",
                "rotate keys",
                None,
                None,
                false,
            )
            .await
            .expect("mint succeeds"),
        });

        assert_eq!(
            v["approveRequest"]["type"],
            "https://trusttasks.org/spec/auth/step-up/approve-request/0.5"
        );
        assert_eq!(v["approveRequest"]["issuer"], vta_did);
        assert_eq!(v["approveRequest"]["recipient"], "did:key:zHolder");
        assert_eq!(v["approveRequest"]["payload"]["sessionId"], "sess-9");
        assert_eq!(v["approveRequest"]["payload"]["targetAcr"], "aal2");
        assert_eq!(v["approveRequest"]["payload"]["reason"], "rotate keys");
        // 0.5: `accepts`, camelCase `didSigned`; `ttl` is `ttlSeconds`.
        assert_eq!(
            v["approveRequest"]["payload"]["accepts"],
            json!(["didSigned", "webauthn"])
        );
        assert!(
            v["approveRequest"]["payload"]
                .get("acceptableEvidence")
                .is_none()
        );
        assert_eq!(
            v["approveRequest"]["payload"]["ttlSeconds"],
            json!(STEP_UP_TTL_SECS)
        );
        assert!(v["approveRequest"]["payload"].get("ttl").is_none());
        let challenge = v["approveRequest"]["payload"]["challenge"]
            .as_str()
            .expect("challenge string");
        assert!(
            challenge.len() >= 16,
            "challenge must carry ≥128 bits: {challenge}"
        );

        // The approve-request is signed (spec: proof REQUIRED) — an
        // eddsa-jcs-2022 authentication proof whose verificationMethod DID is
        // the issuer, and the signature verifies over the served document.
        let proof = &v["approveRequest"]["proof"];
        assert_eq!(proof["type"], "DataIntegrityProof", "{v}");
        assert_eq!(proof["cryptosuite"], "eddsa-jcs-2022", "{v}");
        assert_eq!(proof["proofPurpose"], "authentication", "{v}");
        let task: TrustTask<Value> = serde_json::from_value(v["approveRequest"].clone()).unwrap();
        let signer = crate::auth::verify_trust_task_proof(&task)
            .await
            .expect("approve-request proof verifies");
        assert_eq!(
            signer, vta_did,
            "issuer DID == proof verificationMethod DID"
        );

        // The pending step-up was minted + bound to the caller, ready for the
        // matching approve-response to consume.
        let pending = get_pending_step_up(&ks, challenge).await.unwrap().unwrap();
        assert_eq!(pending.session_id, "sess-9");
        assert_eq!(pending.subject, "did:key:zHolder");
        // self-approval recorded the subject as its own authorized approver.
        assert_eq!(pending.approver, "did:key:zHolder");
        assert_eq!(pending.target_acr, "aal2");
        // The stored record keeps the internal kebab canonical form even
        // though the 0.2 wire says `didSigned` (it's state, not wire).
        assert_eq!(
            pending.acceptable_evidence,
            vec!["did-signed".to_string(), "webauthn".to_string()]
        );
    }

    #[test]
    fn reason_and_context_prefers_summary_and_passes_context_through() {
        // No context → generic reason, no context.
        let no_ctx = json!({ "holder": "did:key:z" });
        let (r, c) = reason_and_context(&no_ctx);
        assert_eq!(r, DEFAULT_STEP_UP_REASON);
        assert!(c.is_none());

        // Context with a summary → the summary IS the reason; context passes through.
        let payload = json!({
            "authorizationContext": {
                "summary": "finance wants to share salaryBand with travel",
                "action": { "kind": "share", "from": "finance", "to": "travel" }
            }
        });
        let (r, c) = reason_and_context(&payload);
        assert_eq!(r, "finance wants to share salaryBand with travel");
        assert_eq!(c.unwrap()["action"]["kind"], "share");

        // Context without a summary → generic reason, but context still carried.
        let summariless = json!({ "authorizationContext": { "action": {} } });
        let (r, c) = reason_and_context(&summariless);
        assert_eq!(r, DEFAULT_STEP_UP_REASON);
        assert!(c.is_some());
    }

    #[tokio::test]
    async fn step_up_challenge_embeds_authorization_context() {
        use vti_common::config::StoreConfig;
        use vti_common::store::Store;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::SESSIONS).unwrap();

        let ctx = json!({
            "type": "https://openvtc.org/cierge/authorization-context/0.1",
            "summary": "finance wants to share salaryBand with travel",
            "risk": "high",
            "action": { "kind": "share", "from": "finance", "to": "travel", "ttlSeconds": 3600 },
        });
        let sk = SigningKey::from_bytes(&[43u8; 32]);
        let (vta_did, mb) = did_key(&sk);
        let secret = issuer_secret(&sk, &format!("{vta_did}#{mb}"));

        let v = json!({
            "approveRequest": mint_pending_step_up(
                &ks,
                &vta_did,
                std::slice::from_ref(&secret),
                "did:key:zHolder",
                "did:key:zHolder",
                false,
                "sess-ctx",
                "finance wants to share salaryBand with travel",
                Some(&ctx),
                None,
                false,
            )
            .await
            .expect("mint succeeds"),
        });

        // The `ext` context rides *inside* the signed surface — the proof
        // covers it (SPEC: "The optional `ext` extension is part of the signed
        // surface").
        let task: TrustTask<Value> = serde_json::from_value(v["approveRequest"].clone()).unwrap();
        let signer = crate::auth::verify_trust_task_proof(&task)
            .await
            .expect("approve-request proof verifies over ext");
        assert_eq!(signer, vta_did);
        let payload = &v["approveRequest"]["payload"];
        // The structured context rode into the approve-request under the
        // reverse-DNS `ext` key (spec-valid for deny_unknown_fields consumers)…
        let ctx = &payload["ext"]["org.openvtc.authorization-context"];
        assert_eq!(ctx["action"]["kind"], "share");
        assert_eq!(ctx["risk"], "high");
        assert_eq!(ctx["action"]["ttlSeconds"], 3600);
        // …and the reason echoes the human summary.
        assert_eq!(
            payload["reason"],
            "finance wants to share salaryBand with travel"
        );
    }
    use trust_tasks_rs::Proof;

    /// did:key for an Ed25519 verifying key (multicodec 0xed01 + key, base58btc).
    fn did_key(sk: &SigningKey) -> (String, String) {
        let pk = sk.verifying_key();
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(pk.as_bytes());
        let mb = multibase::encode(Base::Base58Btc, mc);
        (format!("did:key:{mb}"), mb)
    }

    /// A signing `Secret` for `sk` with verification-method `id` — the shape
    /// the production mint path signs with (through `load_vta_issuer_signer`).
    fn issuer_secret(sk: &SigningKey, id: &str) -> Secret {
        Secret::generate_ed25519(Some(id), Some(sk.as_bytes()))
    }

    /// Build an approve-response-shaped TrustTask and attach a did-signed
    /// eddsa-jcs-2022 proof from `sk` (mirrors the engine's signing side).
    fn signed_doc(sk: &SigningKey, subject: &str, vm: &str) -> TrustTask<Value> {
        signed_doc_for(sk, subject, vm, "assertionMethod")
    }

    /// [`signed_doc`] with the proof made for `purpose`.
    fn signed_doc_for(sk: &SigningKey, subject: &str, vm: &str, purpose: &str) -> TrustTask<Value> {
        // Build a TrustTask<Value> by deserialization (for_payload needs
        // P: Payload, which Value isn't) — proofless, ready to sign.
        let doc_json = json!({
            "id": "approve-resp-1",
            "type": "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "issuer": subject,
            "recipient": "did:web:vta.example",
            "payload": {
                "subject": subject,
                "sessionId": "sess-1",
                "challenge": "VHJhbnNmZXJDb25maXJtTm9uY2VYWQ",
                "decision": "approved",
                "grantedAcr": "aal2",
            },
        });
        let mut doc: TrustTask<Value> = serde_json::from_value(doc_json).unwrap();

        let mut di = DataIntegrityProof::new(
            CryptoSuite::EddsaJcs2022,
            vm.to_string(),
            purpose.to_string(),
            None,
            Some("2026-05-31T00:00:00Z".to_string()),
            None,
        );
        let input = prepare_sign_input(&doc, &di, CryptoSuite::EddsaJcs2022).unwrap();
        let sig = sk.sign(&input);
        di.proof_value = Some(multibase::encode(Base::Base58Btc, sig.to_bytes()));
        let proof_json = serde_json::to_value(&di).unwrap();
        doc.proof = Some(serde_json::from_value::<Proof>(proof_json).unwrap().into());
        doc
    }

    #[tokio::test]
    async fn verifies_a_did_signed_approve_response() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let (did, mb) = did_key(&sk);
        let vm = format!("{did}#{mb}");
        let doc = signed_doc(&sk, &did, &vm);
        assert_eq!(verify_did_signed_gate(&doc, &did).await, Ok(()));
    }

    #[tokio::test]
    async fn rejects_when_proof_absent() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let (did, mb) = did_key(&sk);
        let vm = format!("{did}#{mb}");
        let mut doc = signed_doc(&sk, &did, &vm);
        doc.proof = None;
        assert_eq!(
            verify_did_signed_gate(&doc, &did).await,
            Err(GateError::NoGate)
        );
    }

    #[tokio::test]
    async fn rejects_when_vm_did_is_not_the_subject() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let (did, mb) = did_key(&sk);
        let vm = format!("{did}#{mb}");
        let doc = signed_doc(&sk, &did, &vm);
        // Same valid proof, but a different expected subject.
        assert_eq!(
            verify_did_signed_gate(&doc, "did:key:zSomeoneElse").await,
            Err(GateError::SubjectMismatch)
        );
    }

    /// The approval is the approver's attestation: a valid proof by the right
    /// key, made for `authentication`, is refused.
    #[tokio::test]
    async fn rejects_an_approval_signed_for_authentication() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let (did, mb) = did_key(&sk);
        let vm = format!("{did}#{mb}");
        let doc = signed_doc_for(&sk, &did, &vm, "authentication");
        match verify_did_signed_gate(&doc, &did).await {
            Err(GateError::ProofInvalid(reason)) => {
                assert!(reason.contains("assertionMethod"), "{reason}");
            }
            other => panic!("expected ProofInvalid, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn rejects_a_tampered_document() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let (did, mb) = did_key(&sk);
        let vm = format!("{did}#{mb}");
        let mut doc = signed_doc(&sk, &did, &vm);
        // Tamper the payload after signing → signature no longer verifies.
        doc.payload = json!({ "subject": did, "decision": "approved", "tampered": true });
        assert!(matches!(
            verify_did_signed_gate(&doc, &did).await,
            Err(GateError::ProofInvalid(_))
        ));
    }

    /// This gate is `did:key`-only (no network), so a resolver failure can
    /// only happen one way here: the proof names a method that isn't
    /// `did:key`/`did:peer`, which is refused before any signature is
    /// checked. That refusal and an actual bad signature (above) must render
    /// identically — this call site is unauthenticated (inbound), so it must
    /// never let a caller learn which of the two occurred. This is the one
    /// inbound site with its own `match` over `DiProofError`
    /// (`verify_did_signed_gate` above), so it is the one most at risk of a
    /// silent per-variant divergence.
    #[tokio::test]
    async fn resolver_failure_renders_the_same_as_a_bad_signature() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let (did, mb) = did_key(&sk);
        let vm = format!("{did}#{mb}");

        let mut resolver_fail_doc = signed_doc(&sk, &did, &vm);
        resolver_fail_doc
            .proof
            .as_mut()
            .and_then(|p| p.iter_mut().next())
            .unwrap()
            .verification_method = "did:webvh:QmScid:example.com:glenn#key-0".to_string();

        let mut bad_sig_doc = signed_doc(&sk, &did, &vm);
        bad_sig_doc.payload = json!({ "subject": did, "decision": "approved", "tampered": true });

        let resolver_failure = verify_did_signed_gate(&resolver_fail_doc, &did).await;
        let bad_signature = verify_did_signed_gate(&bad_sig_doc, &did).await;

        match (resolver_failure, bad_signature) {
            (Err(GateError::ProofInvalid(a)), Err(GateError::ProofInvalid(b))) => {
                assert_eq!(
                    a, b,
                    "a resolver failure must render exactly as a bad signature does"
                );
            }
            other => panic!("expected both to be ProofInvalid, got {other:?}"),
        }
    }

    // ── Passkey-only step-up (security decision) ─────────────────────
    //
    // Once a subject has an enrolled passkey verification method, step-up for
    // it MUST be satisfied by a passkey (webauthn) assertion only: mint stops
    // offering `did-signed`, and `handle_approve_response` refuses it
    // (`noGate`) even if a stale or bypassing client sends it anyway. A
    // subject with no passkey keeps the original did-signed-or-webauthn offer.

    /// Build a signed `auth/step-up/approve-response/0.7` document over an
    /// arbitrary `payload` — [`signed_doc_for`] generalised: that helper
    /// fixes the payload shape (no `evidence`, a hardcoded challenge), which
    /// the passkey-gate tests need to vary (a real minted challenge,
    /// `evidence.kind: webauthn`).
    fn signed_approve_response(
        sk: &SigningKey,
        issuer_did: &str,
        vm: &str,
        payload: Value,
    ) -> TrustTask<Value> {
        let doc_json = json!({
            "id": format!("urn:uuid:{}", Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "issuer": issuer_did,
            "recipient": "did:web:vta.example",
            "payload": payload,
        });
        let mut doc: TrustTask<Value> = serde_json::from_value(doc_json).unwrap();
        let mut di = DataIntegrityProof::new(
            CryptoSuite::EddsaJcs2022,
            vm.to_string(),
            "assertionMethod".to_string(),
            None,
            Some("2026-05-31T00:00:00Z".to_string()),
            None,
        );
        let input = prepare_sign_input(&doc, &di, CryptoSuite::EddsaJcs2022).unwrap();
        let sig = sk.sign(&input);
        di.proof_value = Some(multibase::encode(Base::Base58Btc, sig.to_bytes()));
        let proof_json = serde_json::to_value(&di).unwrap();
        doc.proof = Some(serde_json::from_value::<Proof>(proof_json).unwrap().into());
        doc
    }

    /// An `aal1`, single-`did`-factor session ready to elevate.
    fn fresh_session(session_id: &str, did: &str) -> vti_common::auth::session::Session {
        vti_common::auth::session::Session {
            session_id: session_id.to_string(),
            did: did.to_string(),
            challenge: String::new(),
            state: vti_common::auth::session::SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: vec!["did".to_string()],
            acr: "aal1".to_string(),
            acr_expires_at: None,
            token_id: None,
            session_pubkey_b58btc: None,
            not_after: None,
        }
    }

    fn auth_claims_for(did: &str, session_id: &str) -> AuthClaims {
        AuthClaims {
            did: did.to_string(),
            role: crate::acl::Role::Reader,
            allowed_contexts: vec![],
            session_id: session_id.to_string(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec![],
            acr: String::new(),
        }
    }

    fn body_text(out: &TrustTaskOutcome) -> String {
        String::from_utf8_lossy(&out.body).into_owned()
    }

    #[tokio::test]
    async fn mint_drops_did_signed_when_the_approver_has_a_passkey() {
        use vti_common::auth::step_up::get_pending_step_up;
        use vti_common::config::StoreConfig;
        use vti_common::store::Store;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::SESSIONS).unwrap();

        let sk = SigningKey::from_bytes(&[60u8; 32]);
        let (vta_did, mb) = did_key(&sk);
        let secret = issuer_secret(&sk, &format!("{vta_did}#{mb}"));

        let doc = mint_pending_step_up(
            &ks,
            &vta_did,
            std::slice::from_ref(&secret),
            "did:key:zPasskeyHolder",
            "did:key:zPasskeyHolder",
            false,
            "sess-mint-pk",
            "rotate keys",
            None,
            None,
            true, // approver_has_passkey
        )
        .await
        .expect("mint succeeds");

        assert_eq!(doc["payload"]["accepts"], json!(["webauthn"]));

        let challenge = doc["payload"]["challenge"]
            .as_str()
            .expect("challenge string");
        let pending = get_pending_step_up(&ks, challenge).await.unwrap().unwrap();
        assert_eq!(pending.acceptable_evidence, vec!["webauthn".to_string()]);
    }

    #[tokio::test]
    async fn subject_with_no_passkey_keeps_did_signed_step_up() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;

        let sk = SigningKey::from_bytes(&[61u8; 32]);
        let (subject_did, mb) = did_key(&sk);
        let vm = format!("{subject_did}#{mb}");
        let session_id = "sess-no-pk";

        vti_common::auth::session::store_session(
            &state.sessions_ks,
            &fresh_session(session_id, &subject_did),
        )
        .await
        .unwrap();

        // No passkey enrolled anywhere for this DID, so `subject_has_passkey`
        // reports false and mint offers both gates — same as it always has.
        let approver_has_passkey = subject_has_passkey(&state, &subject_did).await;
        assert!(!approver_has_passkey);

        let sk2 = SigningKey::from_bytes(&[62u8; 32]);
        let (vta_did2, mb2) = did_key(&sk2);
        let secret2 = issuer_secret(&sk2, &format!("{vta_did2}#{mb2}"));
        let req = mint_pending_step_up(
            &state.sessions_ks,
            &vta_did2,
            std::slice::from_ref(&secret2),
            &subject_did,
            &subject_did,
            false,
            session_id,
            "reason",
            None,
            None,
            approver_has_passkey,
        )
        .await
        .unwrap();
        let challenge = req["payload"]["challenge"].as_str().unwrap().to_string();

        let payload = json!({
            "subject": subject_did,
            "sessionId": session_id,
            "challenge": challenge,
            "decision": "approved",
            "grantedAcr": "aal2",
        });
        let doc = signed_approve_response(&sk, &subject_did, &vm, payload);
        let auth = auth_claims_for(&subject_did, session_id);

        let out = handle_approve_response(&state, &auth, doc).await;
        let body = body_text(&out);
        assert!(
            body.contains("\"elevated\""),
            "expected elevated, got: {body}"
        );

        let session = vti_common::auth::session::get_session(&state.sessions_ks, session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.acr, "aal2");
        assert!(session.amr.iter().any(|m| m == "did"));
    }

    /// Seed a passkey verification method `#passkey-x` for `did` from
    /// `authenticator` — in the local WebVH store (what gate choice and the
    /// credential lookup read) and the resolver cache (what the signature
    /// check resolves). No attestation record is kept for it.
    #[cfg(feature = "webvh")]
    async fn seed_passkey_vm(
        state: &AppState,
        did: &str,
        authenticator: &crate::test_support::SoftAuthenticator,
    ) {
        let registration = authenticator.register("vta.test", "https://vta.test", "unused");
        let vm = format!("{did}#passkey-x");
        let doc_json = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": vm,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": registration.public_key_multibase,
                "webauthnCredentialId": registration.credential_id,
            }],
            "authentication": [vm],
        });
        let log_line = json!({
            "versionId": "1-test",
            "versionTime": "2026-05-06T00:00:00Z",
            "parameters": {},
            "state": doc_json,
        });
        crate::webvh_store::store_did_log(
            &state.webvh_ks,
            did,
            &serde_json::to_string(&log_line).unwrap(),
        )
        .await
        .unwrap();
        let mut resolver = state.did_resolver.clone().expect("resolver configured");
        resolver
            .add_did_document(did, serde_json::from_value(doc_json).unwrap())
            .await;
    }

    /// A `webauthn` approve-response over `challenge` by `authenticator`,
    /// signed by `sk` (verification method `vm`) as `issuer`.
    #[cfg(feature = "webvh")]
    fn webauthn_response(
        authenticator: &crate::test_support::SoftAuthenticator,
        sk: &SigningKey,
        issuer: &str,
        vm: &str,
        subject: &str,
        session_id: &str,
        challenge: &str,
    ) -> TrustTask<Value> {
        let a = authenticator.assert(
            "vta.test",
            "https://vta.test",
            &general_purpose::URL_SAFE_NO_PAD.encode(challenge.as_bytes()),
            true,
        );
        signed_approve_response(
            sk,
            issuer,
            vm,
            json!({
                "subject": subject,
                "sessionId": session_id,
                "challenge": challenge,
                "decision": "approved",
                "grantedAcr": "aal2",
                "evidence": {
                    "kind": "webauthn",
                    "assertion": {
                        "id": a.credential_id,
                        "rawId": a.credential_id,
                        "type": "public-key",
                        "response": {
                            "authenticatorData": a.authenticator_data,
                            "clientDataJSON": a.client_data_json,
                            "signature": a.signature,
                        },
                    },
                },
            }),
        )
    }

    /// `[webauthn.require]` at the step-up `webauthn` gate, and passkey-only
    /// step-up's fallback: a subject whose only passkey method does not meet
    /// its role's requirement is offered `didSigned` beside `webauthn` (as if
    /// it had none), its passkey's answer is refused (`assertionInvalid`),
    /// and its DID-signed answer elevates — so the requirement never
    /// strands it.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn a_passkey_below_the_requirement_is_refused_and_did_signed_remains() {
        use crate::acl::{AclEntry, Role, store_acl_entry};
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let sk = SigningKey::from_bytes(&[71u8; 32]);
        let (subject_did, mb) = did_key(&sk);
        let vm = format!("{subject_did}#{mb}");
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(&subject_did, Role::Admin, "test"),
        )
        .await
        .unwrap();
        let authenticator = crate::test_support::SoftAuthenticator::new(0x71);
        seed_passkey_vm(&state, &subject_did, &authenticator).await;

        assert!(subject_has_passkey(&state, &subject_did).await, "at any");
        state.config.write().await.webauthn.require =
            toml::from_str("admin = \"attested\"").unwrap();
        let has = subject_has_passkey(&state, &subject_did).await;
        assert!(!has, "no qualifying passkey: treated as none");

        let session_id = "sess-below";
        vti_common::auth::session::store_session(
            &state.sessions_ks,
            &fresh_session(session_id, &subject_did),
        )
        .await
        .unwrap();
        let auth = auth_claims_for(&subject_did, session_id);
        let sk2 = SigningKey::from_bytes(&[72u8; 32]);
        let (vta_did2, mb2) = did_key(&sk2);
        let secret2 = issuer_secret(&sk2, &format!("{vta_did2}#{mb2}"));
        let mint = || {
            mint_pending_step_up(
                &state.sessions_ks,
                &vta_did2,
                std::slice::from_ref(&secret2),
                &subject_did,
                &subject_did,
                false,
                session_id,
                "reason",
                None,
                None,
                has,
            )
        };

        let req = mint().await.unwrap();
        assert_eq!(req["payload"]["accepts"], json!(["didSigned", "webauthn"]));
        let challenge = req["payload"]["challenge"].as_str().unwrap().to_string();
        let doc = webauthn_response(
            &authenticator,
            &sk,
            &subject_did,
            &vm,
            &subject_did,
            session_id,
            &challenge,
        );
        let body = body_text(&handle_approve_response(&state, &auth, doc).await);
        assert!(body.contains("assertionInvalid"), "{body}");
        let session = vti_common::auth::session::get_session(&state.sessions_ks, session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.acr, "aal1", "nothing elevated");

        let req = mint().await.unwrap();
        let challenge = req["payload"]["challenge"].as_str().unwrap().to_string();
        let doc = signed_approve_response(
            &sk,
            &subject_did,
            &vm,
            json!({
                "subject": subject_did,
                "sessionId": session_id,
                "challenge": challenge,
                "decision": "approved",
                "grantedAcr": "aal2",
            }),
        );
        let body = body_text(&handle_approve_response(&state, &auth, doc).await);
        assert!(
            body.contains("\"elevated\""),
            "did-signed still elevates: {body}"
        );
    }

    /// Delegated step-up: the approver's passkey must meet the subject's
    /// role requirement as well as its own. A `reader` approver (nothing
    /// required) answering an `admin` subject's step-up (`attested`) with an
    /// unattested passkey is refused; with the admin requirement lowered it
    /// elevates.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn a_delegated_approver_must_meet_the_subjects_requirement_too() {
        use crate::acl::{AclEntry, Role, store_acl_entry};
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let subject_sk = SigningKey::from_bytes(&[73u8; 32]);
        let (subject_did, _) = did_key(&subject_sk);
        let approver_sk = SigningKey::from_bytes(&[74u8; 32]);
        let (approver_did, approver_mb) = did_key(&approver_sk);
        let approver_vm = format!("{approver_did}#{approver_mb}");
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(&subject_did, Role::Admin, "test"),
        )
        .await
        .unwrap();
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(&approver_did, Role::Reader, "test"),
        )
        .await
        .unwrap();
        let authenticator = crate::test_support::SoftAuthenticator::new(0x74);
        seed_passkey_vm(&state, &approver_did, &authenticator).await;
        state.config.write().await.webauthn.require =
            toml::from_str("admin = \"attested\"").unwrap();

        let session_id = "sess-delegated";
        vti_common::auth::session::store_session(
            &state.sessions_ks,
            &fresh_session(session_id, &subject_did),
        )
        .await
        .unwrap();
        let auth = auth_claims_for(&approver_did, "sess-approver");
        let sk2 = SigningKey::from_bytes(&[75u8; 32]);
        let (vta_did2, mb2) = did_key(&sk2);
        let secret2 = issuer_secret(&sk2, &format!("{vta_did2}#{mb2}"));
        let answer = || async {
            let req = mint_pending_step_up(
                &state.sessions_ks,
                &vta_did2,
                std::slice::from_ref(&secret2),
                &subject_did,
                &approver_did,
                false,
                session_id,
                "reason",
                None,
                None,
                true,
            )
            .await
            .unwrap();
            let challenge = req["payload"]["challenge"].as_str().unwrap().to_string();
            let doc = webauthn_response(
                &authenticator,
                &approver_sk,
                &approver_did,
                &approver_vm,
                &subject_did,
                session_id,
                &challenge,
            );
            body_text(&handle_approve_response(&state, &auth, doc).await)
        };

        let body = answer().await;
        assert!(body.contains("assertionInvalid"), "{body}");
        state.config.write().await.webauthn.require = Default::default();
        let body = answer().await;
        assert!(body.contains("\"elevated\""), "{body}");
    }

    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn passkey_holder_did_signed_is_refused_and_webauthn_is_accepted() {
        use crate::test_support::SoftAuthenticator;

        const RP_ID: &str = "vta.test";
        const ORIGIN: &str = "https://vta.test";

        // `build_signing_test_app_state` sets `public_url =
        // "https://vta.test"`, which `verify_webauthn_gate` derives its RP
        // id/expected origin from.
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;

        let sk = SigningKey::from_bytes(&[63u8; 32]);
        let (subject_did, mb) = did_key(&sk);
        let vm = format!("{subject_did}#{mb}");
        let session_id = "sess-pk";

        // Enroll a passkey VM for the subject — the local WebVH store (what
        // `has_passkey_vm` / `find_passkey_vm_by_credential_id` read) plus the
        // shared DID-resolver cache (what the signature check resolves
        // `publicKeyMultibase` through). No live webvh host needed for
        // either: a hand-built, unchained log line is enough for both reads
        // (see `passkey_vms_of`'s and `preload_self_did_document`'s doc).
        let authenticator = SoftAuthenticator::new(0x64);
        let registration = authenticator.register(RP_ID, ORIGIN, "unused-registration-challenge");
        let passkey_vm_id = format!("{subject_did}#passkey-x");
        let doc_json = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": subject_did,
            "verificationMethod": [{
                "id": passkey_vm_id,
                "type": "Multikey",
                "controller": subject_did,
                "publicKeyMultibase": registration.public_key_multibase,
                "webauthnCredentialId": registration.credential_id,
            }],
            "authentication": [passkey_vm_id],
        });
        let log_line = json!({
            "versionId": "1-test",
            "versionTime": "2026-05-06T00:00:00Z",
            "parameters": {},
            "state": doc_json,
        });
        crate::webvh_store::store_did_log(
            &state.webvh_ks,
            &subject_did,
            &serde_json::to_string(&log_line).unwrap(),
        )
        .await
        .unwrap();
        let mut resolver = state.did_resolver.clone().expect("resolver configured");
        resolver
            .add_did_document(&subject_did, serde_json::from_value(doc_json).unwrap())
            .await;

        vti_common::auth::session::store_session(
            &state.sessions_ks,
            &fresh_session(session_id, &subject_did),
        )
        .await
        .unwrap();
        let auth = auth_claims_for(&subject_did, session_id);

        let approver_has_passkey = subject_has_passkey(&state, &subject_did).await;
        assert!(approver_has_passkey, "the seeded passkey VM must be found");

        let sk2 = SigningKey::from_bytes(&[65u8; 32]);
        let (vta_did2, mb2) = did_key(&sk2);
        let secret2 = issuer_secret(&sk2, &format!("{vta_did2}#{mb2}"));

        // -- 1. A did-signed approve-response is refused with `noGate`. --
        let req1 = mint_pending_step_up(
            &state.sessions_ks,
            &vta_did2,
            std::slice::from_ref(&secret2),
            &subject_did,
            &subject_did,
            false,
            session_id,
            "reason",
            None,
            None,
            approver_has_passkey,
        )
        .await
        .unwrap();
        assert_eq!(req1["payload"]["accepts"], json!(["webauthn"]));
        let challenge1 = req1["payload"]["challenge"].as_str().unwrap().to_string();

        let did_signed_payload = json!({
            "subject": subject_did,
            "sessionId": session_id,
            "challenge": challenge1,
            "decision": "approved",
            "grantedAcr": "aal2",
        });
        let did_signed_doc = signed_approve_response(&sk, &subject_did, &vm, did_signed_payload);
        let out1 = handle_approve_response(&state, &auth, did_signed_doc).await;
        let body1 = body_text(&out1);
        assert!(
            body1.contains("noGate"),
            "a passkey holder's did-signed approve-response must be refused with noGate, got: {body1}"
        );
        let unchanged = vti_common::auth::session::get_session(&state.sessions_ks, session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            unchanged.acr, "aal1",
            "the refused response must not elevate anything"
        );

        // -- 2. A webauthn approve-response over the same passkey is accepted. --
        let req2 = mint_pending_step_up(
            &state.sessions_ks,
            &vta_did2,
            std::slice::from_ref(&secret2),
            &subject_did,
            &subject_did,
            false,
            session_id,
            "reason",
            None,
            None,
            approver_has_passkey,
        )
        .await
        .unwrap();
        let challenge2 = req2["payload"]["challenge"].as_str().unwrap().to_string();

        // The WebAuthn `clientData.challenge` is base64url over the RAW BYTES
        // of the step-up challenge string — `verify_webauthn_gate` passes
        // `challenge.as_bytes()` as the expected-challenge bytes.
        let webauthn_challenge_b64 = general_purpose::URL_SAFE_NO_PAD.encode(challenge2.as_bytes());
        let assertion = authenticator.assert(RP_ID, ORIGIN, &webauthn_challenge_b64, true);

        let webauthn_payload = json!({
            "subject": subject_did,
            "sessionId": session_id,
            "challenge": challenge2,
            "decision": "approved",
            "grantedAcr": "aal2",
            "evidence": {
                "kind": "webauthn",
                "assertion": {
                    "id": assertion.credential_id,
                    "rawId": assertion.credential_id,
                    "type": "public-key",
                    "response": {
                        "authenticatorData": assertion.authenticator_data,
                        "clientDataJSON": assertion.client_data_json,
                        "signature": assertion.signature,
                    },
                },
            },
        });
        let webauthn_doc = signed_approve_response(&sk, &subject_did, &vm, webauthn_payload);
        let out2 = handle_approve_response(&state, &auth, webauthn_doc).await;
        let body2 = body_text(&out2);
        assert!(
            body2.contains("\"elevated\""),
            "a passkey holder's webauthn approve-response must be accepted, got: {body2}"
        );
        let elevated = vti_common::auth::session::get_session(&state.sessions_ks, session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(elevated.acr, "aal2");
        assert!(elevated.amr.iter().any(|m| m == "passkey"));

        // -- 3. approve-response 0.7: the assertion alone is the evidence. --
        vti_common::auth::session::store_session(
            &state.sessions_ks,
            &fresh_session(session_id, &subject_did),
        )
        .await
        .unwrap();
        let req3 = mint_pending_step_up(
            &state.sessions_ks,
            &vta_did2,
            std::slice::from_ref(&secret2),
            &subject_did,
            &subject_did,
            false,
            session_id,
            "reason",
            None,
            None,
            approver_has_passkey,
        )
        .await
        .unwrap();
        let challenge3 = req3["payload"]["challenge"].as_str().unwrap().to_string();
        let unsigned = |payload: Value| -> TrustTask<Value> {
            serde_json::from_value(json!({
                "id": format!("urn:uuid:{}", Uuid::new_v4()),
                "type": "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "issuer": subject_did,
                "recipient": "did:web:vta.example",
                "payload": payload,
            }))
            .unwrap()
        };

        // A refusal without the approver's proof is `proofRequired` (consumer
        // item 1a) — and, refused before the lookup, it leaves the challenge.
        let denied = unsigned(json!({
            "subject": subject_did,
            "sessionId": session_id,
            "challenge": challenge3,
            "decision": "denied",
            "deniedReason": "no",
        }));
        let out = handle_approve_response(&state, &auth, denied).await;
        assert!(
            body_text(&out).contains("proofRequired"),
            "an unproved denial: {}",
            body_text(&out)
        );

        // An unproved `webauthn` approval is accepted, and decides nothing the
        // assertion does not (item 4a): its `grantedAcr` is ignored, so an
        // `aal1` claim cannot fail the step-up, and the level is the
        // passkey's.
        let webauthn_challenge_b64 = general_purpose::URL_SAFE_NO_PAD.encode(challenge3.as_bytes());
        let assertion = authenticator.assert(RP_ID, ORIGIN, &webauthn_challenge_b64, true);
        let approved = unsigned(json!({
            "subject": subject_did,
            "sessionId": session_id,
            "challenge": challenge3,
            "decision": "approved",
            "grantedAcr": "aal1",
            "evidence": {
                "kind": "webauthn",
                "assertion": {
                    "id": assertion.credential_id,
                    "rawId": assertion.credential_id,
                    "type": "public-key",
                    "response": {
                        "authenticatorData": assertion.authenticator_data,
                        "clientDataJSON": assertion.client_data_json,
                        "signature": assertion.signature,
                    },
                },
            },
        }));
        let out = handle_approve_response(&state, &auth, approved).await;
        assert!(
            body_text(&out).contains("\"elevated\""),
            "an unproved webauthn approval: {}",
            body_text(&out)
        );
        let elevated = vti_common::auth::session::get_session(&state.sessions_ks, session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(elevated.acr, "aal2");
        assert!(elevated.amr.iter().any(|m| m == "passkey"));
    }

    /// Step-up user verification (#2702): a passkey approval elevates only on
    /// an assertion that is user-verified, made over the challenge this step-up
    /// minted, and presented once. Each refusal leaves the session at `aal1`.
    #[cfg(feature = "webvh")]
    /// VTI-B180: an unproved `webauthn` approval from a DID that is not the
    /// step-up's approver is refused **without** consuming the pending row,
    /// so the real approver can still answer it.
    #[tokio::test]
    async fn vti_b180_an_outsider_cannot_burn_a_pending_step_up() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let subject = "did:key:z6MkSubjectB180";
        let outsider = "did:key:z6MkOutsiderB180";
        let challenge = "b180-challenge-0123456789abcdef";
        let session_id = "sess-b180";
        store_pending_step_up(
            &state.sessions_ks,
            &new_pending_step_up(
                challenge,
                session_id,
                subject,
                subject,
                false,
                "aal2",
                vec!["webauthn".into()],
                300,
            ),
        )
        .await
        .unwrap();

        let approval: TrustTask<Value> = serde_json::from_value(json!({
            "id": format!("urn:uuid:{}", Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "issuer": outsider,
            "recipient": "did:web:vta.example",
            "payload": {
                "subject": subject,
                "sessionId": session_id,
                "challenge": challenge,
                "decision": "approved",
                "evidence": {
                    "kind": "webauthn",
                    "assertion": {
                        "id": "AA", "rawId": "AA", "type": "public-key",
                        "response": {
                            "authenticatorData": "AA",
                            "clientDataJSON": "AA",
                            "signature": "AA",
                        },
                    },
                },
            },
        }))
        .unwrap();
        let out = handle_approve_response(
            &state,
            &auth_claims_for(outsider, "sess-outsider"),
            approval,
        )
        .await;
        assert!(
            body_text(&out).contains("approverUnauthorized"),
            "the outsider is refused: {}",
            body_text(&out)
        );
        assert!(
            get_pending_step_up(&state.sessions_ks, challenge)
                .await
                .unwrap()
                .is_some(),
            "the pending step-up survives for its real approver"
        );
    }

    #[tokio::test]
    async fn webauthn_step_up_refuses_no_uv_wrong_challenge_and_replay() {
        use crate::test_support::SoftAuthenticator;

        const RP_ID: &str = "vta.test";
        const ORIGIN: &str = "https://vta.test";

        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;

        let sk = SigningKey::from_bytes(&[70u8; 32]);
        let (subject_did, _mb) = did_key(&sk);
        let session_id = "sess-uv";

        // One enrolled passkey for the subject, as in
        // `passkey_holder_did_signed_is_refused_and_webauthn_is_accepted`.
        let authenticator = SoftAuthenticator::new(0x70);
        let registration = authenticator.register(RP_ID, ORIGIN, "unused-registration-challenge");
        let passkey_vm_id = format!("{subject_did}#passkey-uv");
        let doc_json = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": subject_did,
            "verificationMethod": [{
                "id": passkey_vm_id,
                "type": "Multikey",
                "controller": subject_did,
                "publicKeyMultibase": registration.public_key_multibase,
                "webauthnCredentialId": registration.credential_id,
            }],
            "authentication": [passkey_vm_id],
        });
        let log_line = json!({
            "versionId": "1-test",
            "versionTime": "2026-05-06T00:00:00Z",
            "parameters": {},
            "state": doc_json,
        });
        crate::webvh_store::store_did_log(
            &state.webvh_ks,
            &subject_did,
            &serde_json::to_string(&log_line).unwrap(),
        )
        .await
        .unwrap();
        let mut resolver = state.did_resolver.clone().expect("resolver configured");
        resolver
            .add_did_document(&subject_did, serde_json::from_value(doc_json).unwrap())
            .await;
        vti_common::auth::session::store_session(
            &state.sessions_ks,
            &fresh_session(session_id, &subject_did),
        )
        .await
        .unwrap();
        let auth = auth_claims_for(&subject_did, session_id);
        assert!(subject_has_passkey(&state, &subject_did).await);

        let vta_sk = SigningKey::from_bytes(&[71u8; 32]);
        let (vta_did, vta_mb) = did_key(&vta_sk);
        let vta_secret = issuer_secret(&vta_sk, &format!("{vta_did}#{vta_mb}"));
        // A fresh step-up for the subject; its challenge.
        async fn mint(
            state: &AppState,
            vta_did: &str,
            vta_secret: &Secret,
            subject: &str,
            session_id: &str,
        ) -> String {
            let req = mint_pending_step_up(
                &state.sessions_ks,
                vta_did,
                std::slice::from_ref(vta_secret),
                subject,
                subject,
                false,
                session_id,
                "rotate keys",
                None,
                None,
                true,
            )
            .await
            .unwrap();
            req["payload"]["challenge"].as_str().unwrap().to_string()
        }
        async fn acr(state: &AppState, session_id: &str) -> String {
            vti_common::auth::session::get_session(&state.sessions_ks, session_id)
                .await
                .unwrap()
                .unwrap()
                .acr
        }
        // An unsigned 0.7 approval whose evidence is the assertion alone.
        let approval =
            |challenge: &str, assertion: &crate::test_support::SoftAssertion| -> TrustTask<Value> {
                serde_json::from_value(json!({
                    "id": format!("urn:uuid:{}", Uuid::new_v4()),
                    "type": "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
                    "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                    "issuer": subject_did,
                    "recipient": "did:web:vta.example",
                    "payload": {
                        "subject": subject_did,
                        "sessionId": session_id,
                        "challenge": challenge,
                        "decision": "approved",
                        "evidence": {
                            "kind": "webauthn",
                            "assertion": {
                                "id": assertion.credential_id,
                                "rawId": assertion.credential_id,
                                "type": "public-key",
                                "response": {
                                    "authenticatorData": assertion.authenticator_data,
                                    "clientDataJSON": assertion.client_data_json,
                                    "signature": assertion.signature,
                                },
                            },
                        },
                    },
                }))
                .unwrap()
            };
        let b64 = |c: &str| general_purpose::URL_SAFE_NO_PAD.encode(c.as_bytes());

        // -- 1. Presence without user verification (UV flag clear) is refused. --
        let c1 = mint(&state, &vta_did, &vta_secret, &subject_did, session_id).await;
        let no_uv = authenticator.assert(RP_ID, ORIGIN, &b64(&c1), false);
        let out = handle_approve_response(&state, &auth, approval(&c1, &no_uv)).await;
        assert!(
            body_text(&out).contains("assertionInvalid"),
            "an assertion without user verification: {}",
            body_text(&out)
        );
        assert_eq!(acr(&state, session_id).await, "aal1");

        // -- 2. A user-verified assertion over another challenge is refused. --
        let c2 = mint(&state, &vta_did, &vta_secret, &subject_did, session_id).await;
        let other = mint(&state, &vta_did, &vta_secret, &subject_did, session_id).await;
        let wrong = authenticator.assert(RP_ID, ORIGIN, &b64(&other), true);
        let out = handle_approve_response(&state, &auth, approval(&c2, &wrong)).await;
        assert!(
            body_text(&out).contains("assertionInvalid"),
            "an assertion made over a different challenge: {}",
            body_text(&out)
        );
        assert_eq!(acr(&state, session_id).await, "aal1");

        // -- 3. A user-verified assertion over this step-up's challenge elevates. --
        let c3 = mint(&state, &vta_did, &vta_secret, &subject_did, session_id).await;
        let good = authenticator.assert(RP_ID, ORIGIN, &b64(&c3), true);
        let accepted = approval(&c3, &good);
        let out = handle_approve_response(&state, &auth, accepted.clone()).await;
        assert!(
            body_text(&out).contains("\"elevated\""),
            "a user-verified assertion: {}",
            body_text(&out)
        );
        assert_eq!(acr(&state, session_id).await, "aal2");

        // -- 4. Presenting the accepted approval again is refused: the challenge is single-use. --
        vti_common::auth::session::store_session(
            &state.sessions_ks,
            &fresh_session(session_id, &subject_did),
        )
        .await
        .unwrap();
        let out = handle_approve_response(&state, &auth, accepted).await;
        assert!(
            body_text(&out).contains("challengeUnknown"),
            "a replayed approval: {}",
            body_text(&out)
        );
        assert_eq!(acr(&state, session_id).await, "aal1");
    }
}

#[cfg(all(test, feature = "didcomm", feature = "webvh"))]
mod envelope_push_tests {
    use crate::messaging::registry::MediatorBinding;
    use serde_json::json;

    const MEDIATOR: &str = "did:example:mediator";
    const APPROVER: &str = "did:key:zStepUpApprover";
    const CALLER: &str = "did:key:zCaller";

    /// The delegated step-up push goes out under the **envelope** type, with the
    /// task type inside the document.
    ///
    /// This one mattered most and showed least. Step-up approvals to a device
    /// were broken on this path the whole time, and nothing surfaced it: the
    /// reject still carries the `approveRequest` as a relay fallback, so the
    /// ceremony completes by the slow route while the proactive push lands in a
    /// void — delivered, acked, unreadable.
    #[tokio::test]
    async fn delegated_step_up_is_pushed_to_the_approver() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;

        state
            .mediator_registry
            .record_activate(MediatorBinding {
                mediator_did: MEDIATOR.into(),
                endpoint: "https://mediator.test".into(),
            })
            .await;
        {
            let mut cfg = state.config.write().await;
            cfg.messaging = Some(vti_common::config::MessagingConfig {
                mediator_url: String::new(),
                mediator_did: MEDIATOR.into(),
                mediator_host: None,
                setup_acl: false,
                drain_inbox_on_start: false,
            });
        }

        // The shape `mint_pending_step_up` produces: a Trust Task document whose
        // own `type` is the approve-request URI.
        let approve_request = json!({
            "id": "urn:uuid:11111111-1111-1111-1111-111111111111",
            "type": super::STEP_UP_APPROVE_REQUEST_TYPE,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "issuer": "did:key:zVta",
            "payload": { "subject": CALLER, "challenge": "c" },
        });

        super::maybe_push_step_up(&state, APPROVER, CALLER, &approve_request).await;

        let pushed = crate::messaging::push::take_pushes(&state);
        assert_eq!(pushed.len(), 1, "the approver is pushed exactly once");
        assert_eq!(
            pushed[0].body.get("type").and_then(|t| t.as_str()),
            Some(super::STEP_UP_APPROVE_REQUEST_TYPE),
            "the task type belongs in the enveloped document, not on the envelope"
        );
        assert_eq!(pushed[0].recipient_did, APPROVER);
    }

    /// Self-approval is not a delegation, so nothing is pushed at all.
    #[tokio::test]
    async fn self_approval_pushes_nothing() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state
            .mediator_registry
            .record_activate(MediatorBinding {
                mediator_did: MEDIATOR.into(),
                endpoint: "https://mediator.test".into(),
            })
            .await;

        super::maybe_push_step_up(&state, CALLER, CALLER, &json!({})).await;

        assert!(
            state
                .mediator_registry
                .take_outbound(MEDIATOR)
                .await
                .is_empty(),
            "a caller satisfying its own step-up must not ring its own phone"
        );
    }

    // ── #2663: waking a device through its own mediator ─────────────────

    #[cfg(feature = "didcomm")]
    fn wake_requested_for(recipient: &str) -> Vec<String> {
        crate::messaging::mediator_wake::REQUESTED
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, _)| r == recipient)
            .map(|(_, push)| push.clone())
            .collect()
    }

    /// VTI-TRN-070 / VTI-APV-024: a recipient with no ACL wake channel is
    /// woken through its own mediator, once for the push.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn no_acl_wake_channel_asks_the_mediator_once() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let (recipient, _) = crate::test_support::did_for_seed(0xA1);
        crate::trust_tasks::step_up::trigger_gateway_wake(
            &state,
            &recipient,
            "did:web:their-mediator.example",
            "push-a1",
        )
        .await;
        assert_eq!(wake_requested_for(&recipient), vec!["push-a1".to_string()]);
    }

    /// The ACL `DeviceBinding` path stays first: a recipient with a wake
    /// channel is rung through its gateway, and its mediator is not asked.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn an_acl_wake_channel_is_used_and_the_mediator_is_not_asked() {
        use crate::acl::{AclEntry, Role, store_acl_entry};
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let (recipient, _) = crate::test_support::did_for_seed(0xA2);
        let mut entry = AclEntry::new(&recipient, Role::Admin, "test");
        entry.device = Some(vti_common::acl::DeviceBinding {
            device_id: "d1".into(),
            display_name: "phone".into(),
            platform: None,
            registered_at: "2026-11-15T00:00:00Z".into(),
            last_seen_at: None,
            disabled_at: None,
            wiped_at: None,
            hpke_public_key: None,
            // A URL gateway: the HTTPS path, so nothing is dialled here.
            wake: Some(vti_common::acl::WakeChannel {
                gateway: "https://gateway.example".into(),
                handle: "h1".into(),
                allowed_triggers: vec![],
            }),
            uv_key: None,
        });
        store_acl_entry(&state.acl_ks, &entry).await.unwrap();
        crate::trust_tasks::step_up::trigger_gateway_wake(
            &state,
            &recipient,
            "did:web:their-mediator.example",
            "push-a2",
        )
        .await;
        assert!(wake_requested_for(&recipient).is_empty());
    }

    /// VTI-TRN-072: a message named once is never named again — a re-poll,
    /// or a second ring for the same push, does not re-ring a pending request.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_pending_wake_request_is_not_rung_again() {
        use crate::messaging::mediator_wake::{WakeSend, send_once};
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let mediator = "did:web:mediator-a3.example";
        let id = "sha256-of-a-queued-message-a3";
        // No session in a unit test: claimed, then not sent.
        assert_eq!(
            send_once(&state, "did:example:a3", mediator, id).await,
            WakeSend::NoMessaging
        );
        assert_eq!(
            send_once(&state, "did:example:a3", mediator, id).await,
            WakeSend::NotAsked
        );
    }

    /// An older mediator's refusal of the task is consumed quietly by the
    /// inbound spine and the mediator is not asked again.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_mediators_refusal_of_a_wake_request_is_quiet_and_remembered() {
        use crate::messaging::mediator_wake::{WakeSend, note_refusal, send_once};
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let mediator = "did:web:old-mediator-a4.example";
        let _ = send_once(&state, "did:example:a4", mediator, "id-a4-1").await;
        assert!(note_refusal(mediator), "the error answers the wake request");
        assert_eq!(
            send_once(&state, "did:example:a4", mediator, "id-a4-2").await,
            WakeSend::NotAsked
        );
        assert!(
            !note_refusal("did:web:never-asked-a4.example"),
            "an error from anyone else is not a wake refusal"
        );
    }
}

/// Ring the doorbell of every device bound in `context` that has a wake channel — a content-free
/// `push/wake` (the handle and the mediator, nothing else), so the device connects and reads
/// what is due from this VTA (VTI-CAL-043: nothing that passes a mediator or a push service
/// names the event, its community or the principal). Best-effort, never retried: what the device
/// would have been told stays in the calendar it reads. A device with no wake channel is left
/// alone — there is no queued document for its mediator to ring for.
pub(crate) async fn wake_devices_in_context(state: &AppState, context: &str) {
    #[cfg(feature = "didcomm")]
    {
        let entries = match vti_common::acl::list_acl_entries(&state.acl_ks).await {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "calendar wake: the access-control list could not be read");
                return;
            }
        };
        let configured = {
            let cfg = state.config.read().await;
            cfg.messaging.as_ref().map(|m| m.mediator_did.clone())
        };
        let now = now_epoch();
        for entry in entries {
            let Some(device) = entry.device.as_ref() else {
                continue;
            };
            if !device.push_capable()
                || !entry.act_scope().covers(context)
                || !vti_common::acl::entry_stands(&state.acl_ks, &entry, now).await
            {
                continue;
            }
            let Some(mediator) = approver_mediator(
                &entry.did,
                configured.as_deref(),
                state.did_resolver.as_ref(),
            )
            .await
            else {
                continue;
            };
            let push = format!("calendar-wake:{}", Uuid::new_v4());
            trigger_gateway_wake(state, &entry.did, &mediator, &push).await;
        }
    }
    #[cfg(not(feature = "didcomm"))]
    {
        let _ = (state, context);
    }
}
