//! `vtc/members/personhood/{challenge,assert}`.
//!
//! Moved out of `trust_tasks/mod.rs` (#2579); the spine glue and the router
//! stay there.

use super::routing::{Routes, on};
use super::*;

/// Register every task this family serves (#2579).
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, vti_specs::vtc::members::personhood::challenge::v0_1::Payload => handle_personhood_challenge);
    #[allow(deprecated)] // 0.2 is superseded by 0.3 and still served.
    let routes = on!(routes, pa_v0_2::Payload => |state, ctx, doc| {
        handle_personhood_assert(state, ctx, doc, AssertVersion::V0_2)
    });
    on!(routes, pa::Payload => |state, ctx, doc| {
        handle_personhood_assert(state, ctx, doc, AssertVersion::V0_3)
    })
}

// ─── personhood ──────────────────────────────────────────────────────────

/// `vtc/members/personhood/challenge/0.1` — mint the single-use nonce the
/// assert presentation must carry.
///
/// The caller must hold a current row in this community: over REST the route
/// sits behind `AuthClaims`, and the row check here is what that means on a
/// transport with no session. A member mints a challenge for **themselves**.
/// The *subject* may be another member only when the caller holds
/// `vtc.credentials.issue` — the in-person ceremony, where an administrator
/// mints the challenge, reads the derived match code to the person in front of
/// them, and that person's own client answers it.
///
/// The nonce is bound to the subject DID and only a presentation signed by
/// that DID's key can spend it, but a member minting for another member could
/// still probe who is a member (a non-member subject is `notFound`) and stack
/// challenge rows against a victim (VTI-B140), so that is refused before the
/// subject is looked up.
pub(super) async fn handle_personhood_challenge(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let caller = match resolve_holder(state, ctx, &doc).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    let body: pc::Payload = match parse_payload(&doc) {
        Ok(b) => b,
        Err(reject) => return reject,
    };

    // Membership check on the *caller*, standing in for the REST route's
    // session. A stranger who can reach the mediator is not a member.
    match crate::acl::get_acl_entry(&state.acl_ks, &caller).await {
        Ok(Some(entry))
            if entry.is_expired(vti_rooms::clock::unix_secs(vti_rooms::clock::now())) =>
        {
            return reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: format!("ACL entry expired: {caller}"),
                },
            );
        }
        // Minting for oneself, or for another member as an administrator who
        // may issue credentials. The subject is not looked up otherwise.
        Ok(Some(entry))
            if vta_sdk::did_scid::identity(&body.did) == vta_sdk::did_scid::identity(&caller)
                || entry.can(crate::acl::Capability::CredentialsIssue, None) => {}
        Ok(Some(_)) => {
            return reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: "a member mints a personhood challenge only for themselves".into(),
                },
            );
        }
        Ok(None) => {
            return reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: format!("{caller} is not a member of this community"),
                },
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }

    match crate::members::ops::personhood::challenge_inner(state, &body.did).await {
        Ok(res) => success_response(&doc, res),
        Err(e) => task_error_to_reject(&doc, &e),
    }
}

/// The served versions of `vtc/members/personhood/assert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AssertVersion {
    V0_2,
    /// Adds `relationshipProofs`: a witness credential about a relationship DID
    /// counts where that DID signed for this assertion.
    V0_3,
}

/// `vtc/members/personhood/assert/{0.2,0.3}` — present the evidence and, if the
/// community's policy accepts it, take the personhood flag.
///
/// The proven sender must be the subject. Both versions declare
/// `exposure.actsAsSubject: true` — "the asserting member is the subject …
/// exercising their own authority over their own personhood state" — so on
/// a transport that proves who sent the bytes, the party executing is the
/// party being asserted about.
///
/// That check is belt-and-braces rather than the gate. The gate is the
/// presentation, exactly as the published task says: its `holder` must
/// equal the subject and its `proof.challenge` must be the paired nonce,
/// and [`challenge_inner`](crate::members::ops::personhood::challenge_inner)'s
/// counterpart enforces both regardless of who relayed the document.
pub(super) async fn handle_personhood_assert(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    version: AssertVersion,
) -> TrustTaskOutcome {
    let caller = match resolve_holder(state, ctx, &doc).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    #[allow(deprecated)] // 0.2 is read under its own schema.
    let (did, presentation) = match version {
        AssertVersion::V0_2 => match parse_payload::<pa_v0_2::Payload>(&doc) {
            Ok(b) => (b.did.to_string(), serde_json::to_value(&b.presentation)),
            Err(reject) => return reject,
        },
        AssertVersion::V0_3 => match parse_payload::<pa::Payload>(&doc) {
            Ok(b) => (b.did.to_string(), serde_json::to_value(&b.presentation)),
            Err(reject) => return reject,
        },
    };

    if did != caller {
        return reject_with(
            &doc,
            RejectReason::PermissionDenied {
                reason: format!(
                    "personhood is asserted by its subject; {caller} cannot assert for {did}"
                ),
            },
        );
    }

    let presentation = match presentation {
        Ok(v) => v,
        Err(e) => {
            return reject_with(
                &doc,
                RejectReason::MalformedRequest {
                    reason: format!("presentation is not representable as JSON: {e}"),
                },
            );
        }
    };

    // The outcome evidence of each witnessing session a VWC in the presentation
    // cites (VTI-CMP-023), in the payload's own `outcomeEvidence`, read as
    // received: each document's proof and task digest are taken over its members.
    let malformed = |e: vti_common::error::AppError| {
        reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: e.to_string(),
            },
        )
    };
    let evidence = match crate::credentials::witness::outcome_evidence_from_payload(&doc.payload) {
        Ok(e) => e,
        Err(e) => return malformed(e),
    };
    // Read as received too: each entry's proof is taken over its members.
    let relationship_proofs = match version {
        AssertVersion::V0_2 => Vec::new(),
        AssertVersion::V0_3 => {
            match crate::credentials::relationship_proof::relationship_proofs_from_payload(
                &doc.payload,
            ) {
                Ok(p) => p,
                Err(e) => return malformed(e),
            }
        }
    };

    match crate::members::ops::personhood::assert_inner(
        state,
        &did,
        &presentation,
        &evidence,
        &relationship_proofs,
    )
    .await
    {
        Ok(res) => success_response(&doc, res),
        Err(e) => task_error_to_reject(&doc, &e),
    }
}
