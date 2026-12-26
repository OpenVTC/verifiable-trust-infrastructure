//! Inbound `task-consent/decision/0.2` and `0.3` — an approver signs off on a
//! specific privileged task execution, bound to the payload digest they were
//! shown. 0.3 is 0.2 with the decision's proof made for `authentication` (the
//! version an approver at key level 2 or 3 signs with its `operational` key,
//! VTI-KEY-089, VTI-KEY-234) and a `pin` evidence kind; this VTA verifies no
//! evidence kind on a decision it executes, `pin` included — it holds no PIN
//! verifier outside the vault (`vault/sign-trust-task/0.4`) — so a decision
//! carrying any is refused (`evidenceInvalid`, decision/0.3 consumer item 7).
//!
//! This is the decision half of the PDP's `requireConsent` flow (the gate mints
//! the pending request and wakes approvers). The approver's authority is the
//! **proof**, not the bearer token: we verify the Data-Integrity proof, take the
//! proven signer DID, and require it to be a member of the policy-named approver
//! set. At the required threshold the VTA issues a single-use grant the
//! requester's re-submit consumes.

use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask};

use super::TrustTaskOutcome;
use super::helpers::{app_error_to_reject, parse_payload, reject_with, success_response};
use crate::acl::get_acl_entry;
use crate::auth::AuthClaims;
use crate::policy::consent;
use crate::server::AppState;

/// How long a completed grant stays valid for the requester's re-submit.
const GRANT_TTL_SECS: u64 = 600;

// The generated `task-consent/decision/0.2` types — the payload is read with
// them, never a local mirror. The decision is an explicit two-valued enum
// rather than a bool, so a missing or falsy value can never read as assent:
// silence, timeouts and dismissals are denials.
use vti_specs::task_consent::decision::v0_2 as decision;
use vti_specs::task_consent::decision::v0_3 as decision_v0_3;

/// Read a decision of either served version: the payload as 0.2's generated
/// type, and whether it carried `evidence`.
///
/// 0.3's payload schema is 0.2's plus the `pin` evidence kind; the versions
/// otherwise differ only in the relationship the proof is verified under,
/// which the approval verifier reads from the document's own type. A 0.3
/// payload is parsed as 0.3's generated type first, so it is held to its own
/// schema, and read as 0.2's without its `evidence` — which this VTA refuses
/// in any kind, so nothing it would act on is lost.
fn read_decision(doc: &TrustTask<Value>) -> Result<(decision::Payload, bool), TrustTaskOutcome> {
    if doc.type_uri.bare().to_string() != vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_3 {
        let payload: decision::Payload = parse_payload(doc)?;
        let evidence = payload.evidence.is_some();
        return Ok((payload, evidence));
    }
    let v0_3: decision_v0_3::Payload = parse_payload(doc)?;
    let mut without_evidence = doc.payload.clone();
    if let Some(obj) = without_evidence.as_object_mut() {
        obj.remove("evidence");
    }
    let payload = serde_json::from_value(without_evidence).map_err(|e| {
        reject_with(
            doc,
            RejectReason::MalformedRequest {
                reason: format!("payload parse: {e}"),
            },
        )
    })?;
    Ok((payload, v0_3.evidence.is_some()))
}

fn now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Contexts these approvals may confer on the single execution that consumes the
/// grant — the per-task delegation.
///
/// Empty unless the task was a cross-context proposal (`requester_authorized ==
/// false`) with a known `subject_context`. When it was, an approver confers that
/// context **only if they hold authority over it**, resolved against live ACL
/// state, by *either* of two paths:
///   1. **Explicit approve authority** — an `approve_scope` covering the context.
///      This is the least-privilege approver: it may confer without any power to
///      act (`role: Reader`, no `allowed_contexts`).
///   2. **Admin of the context** — `Role::Admin` with context access (super-admin,
///      or the context/an ancestor in `allowed_contexts`). The backward-compatible
///      path: an admin confers what it already holds.
///
/// This is attenuation — an approver can never delegate authority it does not
/// hold, and set membership alone is not authority. The context is conferred only
/// if enough such approvers met the same `min_approvals` threshold the task
/// required; otherwise the grant carries nothing and execution still fails the
/// requester's own authorization.
async fn compute_delegated_contexts(
    state: &AppState,
    pending: &consent::PendingTaskConsent,
    now: u64,
) -> Vec<String> {
    if pending.requester_authorized {
        return Vec::new();
    }
    let Some(ctx) = pending.subject_context.as_deref() else {
        return Vec::new();
    };
    if count_conferrers(state, &pending.approvals, ctx, now).await >= pending.min_approvals {
        vec![ctx.to_string()]
    } else {
        Vec::new()
    }
}

/// How many of `approvers` hold authority to confer `ctx` *now*, against live
/// ACL state.
async fn count_conferrers(state: &AppState, approvers: &[String], ctx: &str, now: u64) -> u32 {
    let mut conferrers = 0u32;
    for approver in approvers {
        // A DID absent from the ACL (or expired) confers nothing — a random
        // approver device cannot grant authority.
        let Ok(Some(entry)) = get_acl_entry(&state.acl_ks, approver).await else {
            continue;
        };
        if !vti_common::acl::entry_stands(&state.acl_ks, &entry, now).await {
            continue;
        }
        if crate::operations::acl::acl_entry_can_confer(&entry, ctx) {
            conferrers += 1;
        }
    }
    conferrers
}

/// The delegated contexts a grant may still confer at the moment it is
/// consumed (VTI-B108).
///
/// [`compute_delegated_contexts`] attenuates at grant time, but the grant is
/// consumed minutes later: an approver whose admin or approve authority over
/// the context was removed in between must not still widen the requester's
/// authority. Each context is re-counted against live ACL state, over the
/// approvers still valid for the current policy, and kept only if at least
/// `min_approvals` of them can still confer it. A context dropped here is not a
/// refusal of the task: execution then runs on the requester's own authority,
/// which is what fails it.
pub(super) async fn reconfirm_delegated_contexts(
    state: &AppState,
    approvers: &[String],
    delegated: Vec<String>,
    min_approvals: u32,
    now: u64,
) -> Vec<String> {
    let mut kept = Vec::with_capacity(delegated.len());
    for ctx in delegated {
        if count_conferrers(state, approvers, &ctx, now).await >= min_approvals.max(1) {
            kept.push(ctx);
        }
    }
    kept
}

/// The pending was read but is gone by the time the decision is recorded — it
/// lapsed, or a concurrent decision resolved it (a denial, or the approval that
/// minted its grant). Rare, and the only rejection after a proven signer that
/// recorded nothing, which made it look identical to a decision that never
/// arrived — so it is audited.
async fn pending_vanished(
    state: &AppState,
    doc: &TrustTask<Value>,
    approver: &str,
    type_uri: &str,
) -> TrustTaskOutcome {
    crate::audit::record_consent(
        &state.audit_sink,
        "consent.decision",
        approver,
        type_uri,
        "denied:no_pending",
        Some("the pending vanished between lookup and decision (lapsed or concurrently resolved)"),
    )
    .await;
    reject_with(
        doc,
        RejectReason::TaskFailed {
            reason: "task-consent/decision:noPending".into(),
            details: None,
        },
    )
}

pub(super) async fn handle_decision(
    state: &AppState,
    _auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let (payload, carries_evidence) = match read_decision(&doc) {
        Ok(p) => p,
        Err(o) => return o,
    };

    // Authority is the proof: verify it and take the *proven* signer DID.
    //
    // The proof must be made for the relationship the decision's version
    // names, with a key listed there: `assertionMethod` on 0.2 (the
    // did-hosting RP's `verify_approval` holds decisions to the same rule),
    // `authentication` on 0.3 (VTI-KEY-089). The other is refused, and from an
    // approver that separates its keys by role only its `operational` key is
    // accepted (VTI-KEY-234).
    //
    // Over the document as received (VTI-45), which the spine recorded.
    let approver =
        match super::received::verify_approval_proof(&doc, &state.trust_task_vm_resolver()).await {
            Ok(did) => did,
            Err(e) => {
                // The only decision path that reaches no audit row: every later
                // rejection records one, but this one has no *proven* actor to
                // attribute it to, and an unverified `from` is not an identity.
                //
                // Log it anyway. Without this line, a decision that arrives and
                // fails verification is indistinguishable from one that never
                // arrived — and those have opposite causes: a broken proof (key
                // rotated, wrong signer, malformed payload) versus wallet/routing.
                // An operator watching an update loop needs to tell them apart.
                tracing::warn!(
                    error = %e,
                    cause = e.cause().unwrap_or_default(),
                    "task-consent decision arrived but failed proof verification; \
                     no approver could be attributed"
                );
                return reject_with(
                    &doc,
                    RejectReason::PermissionDenied {
                        reason: format!("task-consent decision must carry a valid proof: {e}"),
                    },
                );
            }
        };

    let now = now_secs();

    let ks = &state.task_consent_ks;
    // An expired pending reads as absent, so a lapsed request can't be approved.
    let pending =
        match consent::pending_by_wire_digest(ks, payload.payload_digest.as_str(), now).await {
            Ok(Some(p)) => p,
            Ok(None) => {
                crate::audit::record_consent(
                    &state.audit_sink,
                    "consent.decision",
                    &approver,
                    payload.payload_digest.as_str(),
                    "denied:no_pending",
                    Some(
                        "approver decided on a request that no longer exists (expired, \
                      already resolved, or re-minted under a new challenge)",
                    ),
                )
                .await;
                return reject_with(
                    &doc,
                    RejectReason::TaskFailed {
                        reason: "task-consent/decision:noPending".into(),
                        details: Some(json!({ "payloadDigest": payload.payload_digest })),
                    },
                );
            }
            Err(e) => return app_error_to_reject(&doc, e),
        };

    // Bind the decision to this exact request.
    if *payload.challenge != pending.challenge {
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.decision",
            &approver,
            &pending.type_uri,
            "denied:challenge_mismatch",
            Some(&format!("digest={}", pending.digest)),
        )
        .await;
        return reject_with(
            &doc,
            RejectReason::PermissionDenied {
                reason: "challenge does not match the pending request".into(),
            },
        );
    }

    // `actionId` links a decision to a VTC action. A VTA's pending requests
    // belong to no action, so a decision naming one names a different action
    // from the request `payloadDigest` and `challenge` resolve to
    // (`task-consent/decision/0.2`, consumer step 4).
    if let Some(action_id) = &payload.action_id {
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.decision",
            &approver,
            &pending.type_uri,
            "denied:action_mismatch",
            Some(&format!("actionId={}", action_id.as_str())),
        )
        .await;
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: decision::error_codes::ACTION_MISMATCH.code.into(),
                details: None,
            },
        );
    }

    // The proven signer must be a member of the policy-named approver set.
    //
    // Resolved through the same row-first helper the gate uses. Reading
    // `config.policy.approver_sets` directly here — as this did — meant the side
    // that *asks* for a decision and the side that *accepts* one disagreed about
    // who was in the set, so every approver added with `pnm approvals approvers
    // add` (which writes the declarative row) was denied `not_a_member`.
    //
    // A request bound to one approver (a browser's sign-in approved on the
    // member's phone, `oob_sign_in::remote_approval`) names that approver and
    // no set: only its decision counts, whatever any policy set says.
    let members = match &pending.bound_approver {
        // A held HCP grant request is put to the primary, and any key on the
        // person's Management Client list may answer it (the suite's
        // `hcp/management-client/set`, "Changing the list"); with no list
        // to read, the bound approver alone.
        #[cfg(feature = "hcp")]
        Some(bound) if pending.approver_set == super::hcp::HCP_APPROVER_SET => {
            match super::hcp::enrolled(state).await {
                Ok(e) => e.listed.iter().map(ToString::to_string).collect(),
                Err(_) => vec![bound.clone()],
            }
        }
        Some(bound) => vec![bound.clone()],
        // A change to a community instrument: the administrators of its
        // context as they stand now, never a configured set.
        #[cfg(feature = "payments")]
        None if pending.approver_set == super::payments::approval::ADMINISTRATORS_SET => {
            super::payments::approval::administrators_now(state, &pending).await
        }
        None => {
            match super::policy_gate::approver_set_members(state, &pending.approver_set).await {
                Ok(m) => m,
                Err(e) => return app_error_to_reject(&doc, e),
            }
        }
    };
    if !members.iter().any(|m| m == &approver) {
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.decision",
            &approver,
            &pending.type_uri,
            "denied:not_a_member",
            Some(&format!("approverSet={}", pending.approver_set)),
        )
        .await;
        return reject_with(
            &doc,
            RejectReason::PermissionDenied {
                reason: format!(
                    "signer is not a member of approver set '{}'",
                    pending.approver_set
                ),
            },
        );
    }
    // VTI-APV-006: on a request a policy raised, the approver's approve
    // authority must cover where the operation reaches — approve scope `all`
    // where it reaches every context or none. A request bound to one approver
    // was raised by the node for that approver, not by a consent rule.
    if pending.bound_approver.is_none() {
        let reach = pending
            .approval_reach
            .clone()
            .unwrap_or_else(consent::ApprovalReach::everything);
        if !super::policy_gate::holds_approve_authority(state, &approver, &reach, now_secs()).await
        {
            crate::audit::record_consent(
                &state.audit_sink,
                "consent.decision",
                &approver,
                &pending.type_uri,
                "denied:approve_scope_insufficient",
                Some(&format!(
                    "reachAll={}; contexts={}",
                    reach.all,
                    reach.contexts.join(",")
                )),
            )
            .await;
            return reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: if reach.all {
                        "the operation reaches every context of the node, and only approve \
                         scope `all` may approve it"
                            .into()
                    } else {
                        format!(
                            "the signer's approve authority does not cover every context the \
                             operation reaches ({})",
                            reach.contexts.join(", ")
                        )
                    },
                },
            );
        }
    }
    // A requester can't approve their own task when the policy excludes them.
    if pending.exclude_requester && approver == pending.requester_did {
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.decision",
            &approver,
            &pending.type_uri,
            "denied:requester_excluded",
            None,
        )
        .await;
        return reject_with(
            &doc,
            RejectReason::PermissionDenied {
                reason: "the requester may not approve its own task".into(),
            },
        );
    }

    // `evidence` is a factor on top of the proof, and present evidence MUST be
    // verified (`task-consent/decision/0.2` and `0.3`, consumer step 7). This
    // VTA verifies no evidence kind, so a decision carrying one is refused
    // rather than accepted with the factor unchecked: recording it would let
    // the decision document claim an assurance nobody established. That
    // includes 0.3's `pin`, accepted only by an executor holding a PIN
    // verifier for the signer, which this gate does not.
    //
    // A waiting payment's decision is the exception: its instrument's rules
    // may ask for a proof that the owner was verified on their device, and
    // the payments spine verifies the kinds it accepts
    // (`payments::approval::check_proof`).
    #[cfg(feature = "payments")]
    let payment_proof = if super::payments::approval::checks_proof(&pending) {
        use super::payments::approval::{ProofRefusal, check_proof};
        let approving = payload.decision != decision::Decision::Deny;
        match check_proof(state, &pending, &approver, &doc, approving).await {
            Ok(proof) => Some(proof),
            Err(refusal) => {
                let (outcome, why, code, details) = match refusal {
                    ProofRefusal::Required => (
                        "denied:evidence_required",
                        "the instrument asks for a proof of user verification",
                        decision::error_codes::EVIDENCE_REQUIRED.code,
                        Some(json!({ "acceptedKinds": ["webauthn"] })),
                    ),
                    ProofRefusal::Invalid(why) => (
                        "denied:evidence_invalid",
                        why,
                        decision::error_codes::EVIDENCE_INVALID.code,
                        None,
                    ),
                };
                crate::audit::record_consent(
                    &state.audit_sink,
                    "consent.decision",
                    &approver,
                    &pending.type_uri,
                    outcome,
                    Some(why),
                )
                .await;
                return reject_with(
                    &doc,
                    RejectReason::TaskFailed {
                        reason: code.into(),
                        details,
                    },
                );
            }
        }
    } else {
        None
    };
    #[cfg(not(feature = "payments"))]
    let payment_proof: Option<()> = None;
    if payment_proof.is_none() && carries_evidence {
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.decision",
            &approver,
            &pending.type_uri,
            "denied:evidence_invalid",
            Some("this VTA verifies no task-consent evidence kind"),
        )
        .await;
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: decision::error_codes::EVIDENCE_INVALID.code.into(),
                details: None,
            },
        );
    }

    // A denial aborts the request.
    if payload.decision == decision::Decision::Deny {
        // Conditional on the pending still being there: if a concurrent
        // approval already minted its grant, this denial came too late and
        // must not be reported as having refused anything.
        // A bound request is marked denied, so its requester's next poll
        // reads "declined" instead of asking the approver again.
        let removed = if pending.bound_approver.is_some() {
            consent::deny_bound_pending(ks, &pending).await
        } else {
            consent::remove_pending_if_present(ks, &pending).await
        };
        match removed {
            Ok(true) => {}
            Ok(false) => return pending_vanished(state, &doc, &approver, &pending.type_uri).await,
            Err(e) => return app_error_to_reject(&doc, e),
        }
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.decision",
            &approver,
            &pending.type_uri,
            "success:deny",
            Some(&format!("digest={}", pending.digest)),
        )
        .await;
        // A held `hcp/grants/request` ends at a decline (hcp.md §5.2).
        #[cfg(feature = "hcp")]
        super::hcp::consent_decided(state, &pending, &approver, false).await;
        // A waiting payment is denied by its owner's decline.
        #[cfg(feature = "payments")]
        super::payments::approval::consent_decided(state, &pending, &approver, false, None).await;
        return success_response(
            &doc,
            json!({ "status": "denied", "payloadDigest": payload.payload_digest }),
        );
    }

    // A remote UV key change (`operations::uv_key_change`): the approval is
    // not a grant this VTA mints but the phone's own signed decision, which
    // the browser's next heartbeat presents and which is verified again there
    // (signer, digest, recipient, freshness) and spent once. Kept whole, as
    // received, for exactly this device and this request.
    if pending.approver_set == crate::operations::uv_key_change::UV_KEY_CHANGE_APPROVER_SET
        && pending.bound_approver.is_some()
    {
        // The request's challenge *is* the digest of the new key; a decision
        // that does not echo it as both is not for this change.
        if *payload.challenge != *payload.payload_digest.as_str() {
            return reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: "challenge does not match the pending request".into(),
                },
            );
        }
        let received = super::received::document_as_received(&doc);
        let keep_until = now + crate::operations::uv_key_change::DECISION_KEEP_SECS;
        match consent::approve_bound_pending_with_decision(
            ks, &pending, &approver, received, keep_until,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => return pending_vanished(state, &doc, &approver, &pending.type_uri).await,
            Err(e) => return app_error_to_reject(&doc, e),
        }
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.decision",
            &approver,
            &pending.type_uri,
            "success:approve",
            Some(&format!("digest={}; uv-key-change", pending.digest)),
        )
        .await;
        return success_response(
            &doc,
            json!({ "status": "granted", "payloadDigest": payload.payload_digest }),
        );
    }

    // Accumulate the approval; at the threshold, issue a single-use grant.
    let updated = match consent::add_approval(ks, &pending.digest, &approver, now).await {
        Ok(Some(p)) => p,
        Ok(None) => return pending_vanished(state, &doc, &approver, &pending.type_uri).await,
        Err(e) => return app_error_to_reject(&doc, e),
    };

    if updated.approvals.len() as u32 >= updated.min_approvals {
        // Per-task delegation. When the requester could not self-authorize the
        // task's context, the approvals confer execution authority for it — but
        // only if the approvers actually hold admin there. Resolved here, at the
        // moment the grant is minted, against live ACL state.
        let delegated_contexts = compute_delegated_contexts(state, &updated, now).await;
        let grant = consent::TaskConsentGrant {
            digest: updated.digest.clone(),
            requester_did: updated.requester_did.clone(),
            type_uri: updated.type_uri.clone(),
            approvers: updated.approvals.clone(),
            // Carry what the approvers were shown through to execution, which
            // re-asserts it before committing. Without this the grant would
            // authorize the payload but say nothing about the state it was
            // approved against — and a human in the loop makes that window
            // minutes wide.
            state_pin: updated.state_pin.clone(),
            guards: updated.guards.clone(),
            delegated_contexts,
            approval_reach: updated.approval_reach.clone(),
            granted_at: now,
            expires_at: now + GRANT_TTL_SECS,
        };
        // The grant and the pending's retirement are one conditional batch:
        // a denial (or another approval's grant) that resolved the request
        // since `add_approval` wins, and this approval mints nothing.
        match consent::grant_from_pending(ks, &grant, now).await {
            Ok(true) => {}
            Ok(false) => return pending_vanished(state, &doc, &approver, &updated.type_uri).await,
            Err(e) => return app_error_to_reject(&doc, e),
        }
        // The approval that crossed the threshold, then the grant it minted:
        // two rows so the trail shows both the final approver and the single-use
        // grant the requester will consume.
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.decision",
            &approver,
            &updated.type_uri,
            "success:approve",
            Some(&format!(
                "digest={}; approvals={}/{}",
                updated.digest,
                updated.approvals.len(),
                updated.min_approvals
            )),
        )
        .await;
        crate::audit::record_consent(
            &state.audit_sink,
            "consent.granted",
            &updated.requester_did,
            &updated.type_uri,
            "success",
            Some(&format!(
                "digest={}; approvers={}",
                updated.digest,
                updated.approvals.join(",")
            )),
        )
        .await;
        // A held `hcp/grants/request`: the approval registers its client
        // (hcp.md §5.2, decision 10).
        #[cfg(feature = "hcp")]
        super::hcp::consent_decided(state, &updated, &approver, true).await;
        // A waiting payment: the owner's approval becomes a mandate for
        // exactly that payment (payments.md §8).
        #[cfg(feature = "payments")]
        super::payments::approval::consent_decided(
            state,
            &updated,
            &approver,
            true,
            payment_proof.flatten(),
        )
        .await;
        // Nudge the requester that a grant is ready, so it re-submits at once
        // instead of polling. Best-effort — the grant is already durable; a lost
        // notice only costs the requester a poll cycle.
        super::consent_request::push_granted(
            state,
            &updated.requester_did,
            &updated.wire_digest,
            &updated.correlator,
            &updated.type_uri,
        )
        .await;
        return success_response(
            &doc,
            json!({
                "status": "granted",
                "payloadDigest": payload.payload_digest,
                "approvals": updated.approvals.len(),
            }),
        );
    }

    crate::audit::record_consent(
        &state.audit_sink,
        "consent.decision",
        &approver,
        &updated.type_uri,
        "success:approve_partial",
        Some(&format!(
            "digest={}; approvals={}/{}",
            updated.digest,
            updated.approvals.len(),
            updated.min_approvals
        )),
    )
    .await;
    success_response(
        &doc,
        json!({
            "status": "pending",
            "payloadDigest": payload.payload_digest,
            "approvals": updated.approvals.len(),
            "needed": updated.min_approvals,
        }),
    )
}

/// `vta_hcp::policy::APPROVAL_COLLECT_WINDOW` is this grant's life: the HCP
/// provider forgets a hold on the assumption that an approval is collected
/// within it (`vta_hcp::request::remembered_until`).
#[cfg(all(test, feature = "hcp"))]
#[test]
fn hcp_approval_collect_window_is_the_consent_grants_life() {
    assert_eq!(
        vta_hcp::policy::APPROVAL_COLLECT_WINDOW,
        std::time::Duration::from_secs(GRANT_TTL_SECS)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Role;
    use crate::test_support::{build_signing_test_app_state, seed_acl_entry};

    /// A least-privilege approver (VTI-ACL-041): no act authority, approve
    /// scope as given.
    async fn enrol_approver(state: &AppState, did: &str, scope: vta_sdk::acl::ApproveScope) {
        let mut entry = crate::acl::AclEntry::new(did, Role::Monitor, "test");
        entry.approve_scope = scope;
        crate::acl::store_acl_entry(&state.acl_ks, &entry)
            .await
            .unwrap();
    }

    /// The reported failure, end to end.
    ///
    /// A least-privilege approver enrolled in the VTA's `approver_set` — an ACL
    /// entry with no act authority and an approve scope (VTI-ACL-041), which is
    /// what lets its approval count (VTI-APV-006) — signs a decision and submits
    /// it on an intrinsic-sender transport. Before the
    /// ceremony carve-out the transport gate refused it before dispatch, so the
    /// grant never appeared: the human approved, the wallet sent, the VTA
    /// discarded it, the requester re-submitted into a pending that could never
    /// be granted, and nothing in the log said so.
    ///
    /// Runs the real transport gate, not a hand-made claim, so a regression in
    /// either half — the gate refusing again, or the spine rejecting the
    /// zero-authority claim — fails here. The assertion that matters is the last
    /// one: a consumable grant exists.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn an_unenrolled_approvers_decision_mints_the_grant() {
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
        use affinidi_secrets_resolver::secrets::Secret;

        let (state, _dir) = build_signing_test_app_state().await;

        // The approver: a locally-minted `did:key`, exactly as the browser
        // plugin's approver identity is. No ACL entry, deliberately.
        let mut secret = Secret::generate_ed25519(None, Some(&[0xA7; 32]));
        let pub_mb = secret.get_public_keymultibase().expect("approver pubkey");
        let approver = format!("did:key:{pub_mb}");
        secret.id = format!("{approver}#{pub_mb}");
        // Approve authority and nothing else: no act scope, no context.
        enrol_approver(&state, &approver, vta_sdk::acl::ApproveScope::All).await;

        // …but it IS a member of the set the policy names.
        //
        // Seeded into the **declarative row**, which is what `pnm approvals
        // approvers add` writes — deliberately not `config.policy.approver_sets`.
        // Seeding config was the shape of this test before, and it is why the
        // field failure went unnoticed: the decision handler read config alone,
        // so a config-seeded test passed while every set built the documented way
        // was denied `not_a_member`. Seed the row and the test exercises the path
        // operators actually use.
        crate::policy::seed_declarative_approvals(
            &state.policy_ks,
            &[],
            &std::collections::HashMap::from([(
                "webvh-approvers".to_string(),
                vec![approver.clone()],
            )]),
            &vta_sdk::tt_time::now_rfc3339_offset(),
        )
        .await
        .expect("seed the approver set into the declarative row");

        // An outstanding pending, as the gate would have minted it for a
        // requester that can authorize the task itself (so no delegation is in
        // play — the approver's ACL standing is not consulted by any of the
        // consent logic, only by the transport gate this test exercises).
        const REQUESTER: &str = "did:key:zRequestingAgent";
        const TYPE_URI: &str = "https://trusttasks.org/spec/vta/webvh/dids/update/1.0";
        let task_payload = json!({ "did": "did:webvh:zScid:example.com:thing" });
        let digest = consent::payload_digest(TYPE_URI, &task_payload).unwrap();
        let challenge = "0123456789abcdef0123456789abcdef";
        let wire_digest = consent::wire_digest(TYPE_URI, &task_payload, challenge).unwrap();
        let now = now_secs();
        consent::store_pending(
            &state.task_consent_ks,
            &consent::PendingTaskConsent {
                digest: digest.clone(),
                wire_digest: wire_digest.clone(),
                correlator: "urn:uuid:test-correlator".into(),
                type_uri: TYPE_URI.into(),
                requester_did: REQUESTER.into(),
                approver_set: "webvh-approvers".into(),
                min_approvals: 1,
                exclude_requester: true,
                challenge: challenge.into(),
                approvals: vec![],
                state_pin: None,
                guards: Default::default(),
                subject_context: None,
                requester_authorized: true,
                bound_approver: None,
                approval_reach: None,
                created_at: now,
                expires_at: now + 900,
            },
        )
        .await
        .unwrap();

        // The decision the wallet signs and sends.
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2,
            "issuer": approver,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": {
                "challenge": challenge,
                "payloadDigest": wire_digest,
                "decision": "approve",
            },
        });
        // The approver's decision is an attestation: `assertionMethod`.
        let proof = DataIntegrityProof::sign(
            &doc,
            &secret,
            SignOptions::new().with_proof_purpose("assertionMethod"),
        )
        .await
        .expect("sign the decision");
        doc.as_object_mut()
            .unwrap()
            .insert("proof".into(), serde_json::to_value(proof).unwrap());
        let body = serde_json::to_vec(&doc).unwrap();

        // The transport gate, for real. Previously this returned
        // `Forbidden("DID not in ACL: …")` and the decision died here.
        let auth = crate::messaging::auth::auth_for_trust_task_envelope(&state, &approver, &body)
            .await
            .expect("a least-privilege approver must get past the transport gate");
        assert_eq!(auth.role, Role::Monitor, "…on a claim that confers nothing");

        let outcome = crate::trust_tasks::dispatch_trust_task_core(
            &state,
            &auth,
            &body,
            crate::trust_tasks::transport::TransportConfidentiality::EndToEnd,
        )
        .await;
        let reply: Value = serde_json::from_slice(&outcome.body).unwrap();
        assert_eq!(
            reply.pointer("/payload/status").and_then(Value::as_str),
            Some("granted"),
            "the decision must be recorded and cross the threshold: {reply}"
        );

        // …and the requester's re-submit finds a grant waiting for it. This is
        // the line that was never reached in the field.
        let grant = consent::consume_grant(
            &state.task_consent_ks,
            REQUESTER,
            TYPE_URI,
            &digest,
            now_secs(),
        )
        .await
        .unwrap()
        .expect("a consumable grant must exist for the requester");
        assert_eq!(grant.approvers, vec![approver]);
    }

    /// A decision is the approver's attestation. One whose proof is made for
    /// `authentication` is refused before any pending is consulted, and so is
    /// one with no proof, exactly as the did-hosting RP's `verify_approval`
    /// refuses them.
    #[tokio::test]
    async fn a_decision_signed_for_authentication_is_refused() {
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
        use affinidi_secrets_resolver::secrets::Secret;

        let (state, _dir) = build_signing_test_app_state().await;
        let mut secret = Secret::generate_ed25519(None, Some(&[0xB3; 32]));
        let pub_mb = secret.get_public_keymultibase().expect("approver pubkey");
        let approver = format!("did:key:{pub_mb}");
        secret.id = format!("{approver}#{pub_mb}");
        let vta_did = state.config.read().await.vta_did.clone().unwrap();

        let decision = |purpose: Option<&'static str>| {
            let secret = secret.clone();
            let approver = approver.clone();
            let vta_did = vta_did.clone();
            async move {
                let mut doc = json!({
                    "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                    "type": vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2,
                    "issuer": approver,
                    "recipient": vta_did,
                    "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                    "payload": {
                        "challenge": "9c1f4b7a2e6d80f35a4c9b1e7d2f6083",
                        "payloadDigest": "zQmSK9pGKFnmc77pqyNAPJyPKt8rMqctngfg3vwuMArwGYZ",
                        "decision": "approve",
                    },
                });
                if let Some(purpose) = purpose {
                    let proof = DataIntegrityProof::sign(
                        &doc,
                        &secret,
                        SignOptions::new().with_proof_purpose(purpose),
                    )
                    .await
                    .expect("sign the decision");
                    doc["proof"] = serde_json::to_value(proof).unwrap();
                }
                serde_json::from_value::<TrustTask<Value>>(doc).unwrap()
            }
        };
        let claims = crate::test_support::super_admin_claims();

        for (purpose, why) in [
            (
                Some("authentication"),
                "an operational proof is not an approval",
            ),
            (None, "an unsigned decision authorizes nothing"),
        ] {
            let outcome = handle_decision(&state, &claims, decision(purpose).await).await;
            let reply: Value = serde_json::from_slice(&outcome.body).unwrap();
            assert!(
                reply["type"]
                    .as_str()
                    .is_some_and(|t| t.contains("trust-task-error")),
                "{why}: {reply}"
            );
            assert!(
                reply.to_string().contains("valid proof"),
                "{why}: refused at the proof, before any pending: {reply}"
            );
        }

        // The same decision made for `assertionMethod` gets past the proof, and
        // is refused only for having no pending to decide.
        let outcome =
            handle_decision(&state, &claims, decision(Some("assertionMethod")).await).await;
        let reply: Value = serde_json::from_slice(&outcome.body).unwrap();
        assert!(
            !reply.to_string().contains("valid proof"),
            "an assertionMethod decision passes the proof check: {reply}"
        );
    }

    /// `task-consent/decision/0.2`'s two members this VTA cannot honour are
    /// refused under their own codes rather than ignored: an `actionId` names a
    /// VTC action, which no VTA request belongs to (`actionMismatch`), and
    /// present `evidence` must be verified, which this VTA cannot do for any
    /// kind (`evidenceInvalid`). Neither decision is recorded.
    #[tokio::test]
    async fn a_decision_naming_an_action_or_carrying_evidence_is_refused() {
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
        use affinidi_secrets_resolver::secrets::Secret;

        let (state, _dir) = build_signing_test_app_state().await;
        let mut secret = Secret::generate_ed25519(None, Some(&[0xC5; 32]));
        let pub_mb = secret.get_public_keymultibase().expect("approver pubkey");
        let approver = format!("did:key:{pub_mb}");
        secret.id = format!("{approver}#{pub_mb}");
        crate::policy::seed_declarative_approvals(
            &state.policy_ks,
            &[],
            &std::collections::HashMap::from([("ops".to_string(), vec![approver.clone()])]),
            &vta_sdk::tt_time::now_rfc3339_offset(),
        )
        .await
        .unwrap();

        const TYPE_URI: &str = "https://trusttasks.org/spec/vta/webvh/dids/update/1.0";
        let task_payload = json!({ "did": "did:webvh:zScid:example.com:thing" });
        let challenge = "0123456789abcdef0123456789abcdef";
        let wire_digest = consent::wire_digest(TYPE_URI, &task_payload, challenge).unwrap();
        let now = now_secs();
        consent::store_pending(
            &state.task_consent_ks,
            &consent::PendingTaskConsent {
                digest: consent::payload_digest(TYPE_URI, &task_payload).unwrap(),
                wire_digest: wire_digest.clone(),
                correlator: "urn:uuid:test-correlator".into(),
                type_uri: TYPE_URI.into(),
                requester_did: "did:key:zRequestingAgent".into(),
                approver_set: "ops".into(),
                min_approvals: 1,
                exclude_requester: true,
                challenge: challenge.into(),
                approvals: vec![],
                state_pin: None,
                guards: Default::default(),
                subject_context: None,
                requester_authorized: true,
                bound_approver: None,
                approval_reach: None,
                created_at: now,
                expires_at: now + 900,
            },
        )
        .await
        .unwrap();
        enrol_approver(&state, &approver, vta_sdk::acl::ApproveScope::All).await;
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        let claims = crate::test_support::super_admin_claims();

        let mut replies = Vec::new();
        // decision/0.3 consumer item 7: `pin` is accepted only by an executor
        // holding a PIN verifier for the signer, which this gate does not —
        // so a 0.3 decision carrying one, signed for `authentication`
        // (VTI-KEY-089), is refused `evidenceInvalid` like any other kind.
        let pin = json!({ "evidence": { "kind": "pin", "proof": "A".repeat(86) } });
        for (extra, type_uri, purpose) in [
            (
                json!({ "actionId": "act-1" }),
                vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2,
                "assertionMethod",
            ),
            (
                json!({ "evidence": { "kind": "approverSigned", "statement": {} } }),
                vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2,
                "assertionMethod",
            ),
            (
                pin,
                vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_3,
                "authentication",
            ),
        ] {
            let mut payload = json!({
                "challenge": challenge,
                "payloadDigest": wire_digest,
                "decision": "approve",
            });
            for (k, v) in extra.as_object().unwrap() {
                payload[k] = v.clone();
            }
            let mut doc = json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": type_uri,
                "issuer": approver,
                "recipient": vta_did,
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "payload": payload,
            });
            let proof = DataIntegrityProof::sign(
                &doc,
                &secret,
                SignOptions::new().with_proof_purpose(purpose),
            )
            .await
            .expect("sign the decision");
            doc["proof"] = serde_json::to_value(proof).unwrap();
            let doc: TrustTask<Value> = serde_json::from_value(doc).unwrap();
            let outcome = handle_decision(&state, &claims, doc).await;
            replies.push(String::from_utf8_lossy(&outcome.body).into_owned());
        }
        assert!(
            replies[0].contains("task-consent/decision:actionMismatch"),
            "{}",
            replies[0]
        );
        assert!(
            replies[1].contains("task-consent/decision:evidenceInvalid"),
            "{}",
            replies[1]
        );
        assert!(
            replies[2].contains("task-consent/decision:evidenceInvalid"),
            "{}",
            replies[2]
        );
        let pending = consent::pending_by_wire_digest(&state.task_consent_ks, &wire_digest, now)
            .await
            .unwrap()
            .expect("the pending is still open");
        assert!(pending.approvals.is_empty(), "nothing was recorded");
    }

    /// VTI-APV-006 at the decision: an approver whose approve scope does not
    /// cover every context the operation reaches is refused, and approve scope
    /// `all` is needed where it reaches every context.
    #[tokio::test]
    async fn vti_apv_006_an_approval_needs_approve_authority_over_the_reach() {
        use vta_sdk::acl::ApproveScope;
        let (state, _dir) = build_signing_test_app_state().await;
        let now = now_secs();
        let reach = |contexts: &[&str], all: bool| consent::ApprovalReach {
            contexts: contexts.iter().map(|c| c.to_string()).collect(),
            all,
        };
        enrol_approver(
            &state,
            "did:key:zAcme",
            ApproveScope::Contexts(vec!["acme".into()]),
        )
        .await;
        enrol_approver(&state, "did:key:zAll", ApproveScope::All).await;
        seed_acl_entry(&state.acl_ks, "did:key:zSuper", Role::Admin, vec![]).await;
        let holds = |did: &'static str, r: consent::ApprovalReach| {
            let state = &state;
            async move { super::super::policy_gate::holds_approve_authority(state, did, &r, now).await }
        };
        assert!(holds("did:key:zAcme", reach(&["acme", "acme/eng"], false)).await);
        assert!(!holds("did:key:zAcme", reach(&["acme", "globex"], false)).await);
        assert!(!holds("did:key:zAcme", reach(&["acme"], true)).await);
        assert!(holds("did:key:zAll", reach(&["acme", "globex"], false)).await);
        assert!(holds("did:key:zAll", reach(&[], true)).await);
        // An administrator with unrestricted act scope but no approve scope
        // does not hold approve scope `all`.
        assert!(holds("did:key:zSuper", reach(&["acme"], false)).await);
        assert!(!holds("did:key:zSuper", reach(&[], true)).await);
        // No ACL entry, no authority.
        assert!(!holds("did:key:zStranger", reach(&["acme"], false)).await);
    }

    const OPENVTC: &str = "openvtc";
    const ADMIN_A: &str = "did:key:zAdminOpenvtc";
    const ADMIN_OTHER: &str = "did:key:zAdminElsewhere";
    const READER: &str = "did:key:zReaderOpenvtc";
    const STRANGER: &str = "did:key:zNotInAcl";

    /// A cross-context pending awaiting `min` approvals for `OPENVTC`.
    fn cross_context_pending(approvals: Vec<String>, min: u32) -> consent::PendingTaskConsent {
        consent::PendingTaskConsent {
            digest: "d".into(),
            wire_digest: "w".into(),
            correlator: "urn:uuid:test-correlator".into(),
            type_uri: "https://…/dids/update/1.0".into(),
            requester_did: "did:key:zAgent".into(),
            approver_set: "openvtc-admins".into(),
            min_approvals: min,
            exclude_requester: true,
            challenge: "nonce".into(),
            approvals,
            state_pin: None,
            guards: Default::default(),
            subject_context: Some(OPENVTC.into()),
            requester_authorized: false,
            bound_approver: None,
            approval_reach: None,
            created_at: 0,
            expires_at: u64::MAX,
        }
    }

    #[tokio::test]
    async fn context_admin_approval_confers_the_context() {
        let (state, _dir) = build_signing_test_app_state().await;
        seed_acl_entry(&state.acl_ks, ADMIN_A, Role::Admin, vec![OPENVTC.into()]).await;

        let pending = cross_context_pending(vec![ADMIN_A.into()], 1);
        assert_eq!(
            compute_delegated_contexts(&state, &pending, 1000).await,
            vec![OPENVTC.to_string()],
            "an admin of the context confers it"
        );
    }

    #[tokio::test]
    async fn approval_from_admin_of_another_context_confers_nothing() {
        let (state, _dir) = build_signing_test_app_state().await;
        seed_acl_entry(
            &state.acl_ks,
            ADMIN_OTHER,
            Role::Admin,
            vec!["some-other-ctx".into()],
        )
        .await;

        let pending = cross_context_pending(vec![ADMIN_OTHER.into()], 1);
        assert!(
            compute_delegated_contexts(&state, &pending, 1000)
                .await
                .is_empty(),
            "an admin of a different context cannot delegate this one"
        );
    }

    #[tokio::test]
    async fn a_reader_of_the_context_confers_nothing() {
        // Attenuation: holding the context as a non-admin is not authority to delegate.
        let (state, _dir) = build_signing_test_app_state().await;
        seed_acl_entry(&state.acl_ks, READER, Role::Reader, vec![OPENVTC.into()]).await;

        let pending = cross_context_pending(vec![READER.into()], 1);
        assert!(
            compute_delegated_contexts(&state, &pending, 1000)
                .await
                .is_empty(),
            "a reader of the context is not an admin of it"
        );
    }

    #[tokio::test]
    async fn an_approver_absent_from_the_acl_confers_nothing() {
        let (state, _dir) = build_signing_test_app_state().await;
        let pending = cross_context_pending(vec![STRANGER.into()], 1);
        assert!(
            compute_delegated_contexts(&state, &pending, 1000)
                .await
                .is_empty(),
            "a signer with no ACL entry has no authority to delegate"
        );
    }

    #[tokio::test]
    async fn delegation_requires_meeting_the_threshold_with_context_admins() {
        // Two approvals required, but only one is a context-admin ⇒ no delegation.
        let (state, _dir) = build_signing_test_app_state().await;
        seed_acl_entry(&state.acl_ks, ADMIN_A, Role::Admin, vec![OPENVTC.into()]).await;
        seed_acl_entry(&state.acl_ks, READER, Role::Reader, vec![OPENVTC.into()]).await;

        let pending = cross_context_pending(vec![ADMIN_A.into(), READER.into()], 2);
        assert!(
            compute_delegated_contexts(&state, &pending, 1000)
                .await
                .is_empty(),
            "one context-admin cannot meet a threshold of two"
        );
    }

    #[tokio::test]
    async fn a_super_admin_approver_can_confer_any_context() {
        let (state, _dir) = build_signing_test_app_state().await;
        // Empty contexts + Admin role = super-admin (unrestricted).
        seed_acl_entry(&state.acl_ks, ADMIN_A, Role::Admin, vec![]).await;

        let pending = cross_context_pending(vec![ADMIN_A.into()], 1);
        assert_eq!(
            compute_delegated_contexts(&state, &pending, 1000).await,
            vec![OPENVTC.to_string()],
        );
    }

    #[tokio::test]
    async fn a_self_authorized_task_never_delegates() {
        let (state, _dir) = build_signing_test_app_state().await;
        seed_acl_entry(&state.acl_ks, ADMIN_A, Role::Admin, vec![OPENVTC.into()]).await;

        let mut pending = cross_context_pending(vec![ADMIN_A.into()], 1);
        pending.requester_authorized = true;
        assert!(
            compute_delegated_contexts(&state, &pending, 1000)
                .await
                .is_empty(),
            "the requester already held the context — nothing to delegate"
        );
    }

    #[tokio::test]
    async fn a_pure_approver_with_approve_scope_confers_without_admin() {
        // Fix 1: a least-privilege approver — a Reader that can act nowhere —
        // still confers the context through explicit `approve_scope`.
        let (state, _dir) = build_signing_test_app_state().await;
        let entry = crate::acl::AclEntry::new(ADMIN_A, Role::Reader, "did:key:zSetup")
            .with_approve_scope(crate::acl::ApproveScope::Contexts(vec![OPENVTC.into()]));
        crate::acl::store_acl_entry(&state.acl_ks, &entry)
            .await
            .unwrap();

        let pending = cross_context_pending(vec![ADMIN_A.into()], 1);
        assert_eq!(
            compute_delegated_contexts(&state, &pending, 1000).await,
            vec![OPENVTC.to_string()],
            "a non-admin approver with approve authority still confers the context"
        );
    }

    #[tokio::test]
    async fn an_approve_all_approver_confers_any_context_without_admin() {
        let (state, _dir) = build_signing_test_app_state().await;
        let entry = crate::acl::AclEntry::new(ADMIN_A, Role::Reader, "did:key:zSetup")
            .with_approve_scope(crate::acl::ApproveScope::All);
        crate::acl::store_acl_entry(&state.acl_ks, &entry)
            .await
            .unwrap();

        let pending = cross_context_pending(vec![ADMIN_A.into()], 1);
        assert_eq!(
            compute_delegated_contexts(&state, &pending, 1000).await,
            vec![OPENVTC.to_string()],
        );
    }
}
