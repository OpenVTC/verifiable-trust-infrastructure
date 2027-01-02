//! `vtc/members/personhood/{challenge,assert,revoke}` — personhood
//! lifecycle (Phase 4 M4.3 + M4.4). Spec §6.3 + planning-review D2 (VP-only
//! assert). All three are signed documents only
//! (`trust_tasks::member_tasks`); revoke's bearer REST route had no caller
//! once the spine dispatched it (#1809) and was removed.
//!
//! ## Three verbs, three Trust Tasks
//!
//! 1. `vtc/members/personhood/challenge/0.1` — mints a single-use
//!    nonce + 10-min TTL. The assert body's `presentation.proof.
//!    challenge` field must match. Single-use → consumed on
//!    successful assert. Reuses the rotation-challenge storage
//!    pattern: `passkey_ks` keyspace, `personhood_chal:` prefix.
//!
//! 2. `vtc/members/personhood/assert/{0.2,0.3}` — accepts a VP signed by the
//!    member's `#key-0`. Flow:
//!    - Consume the challenge (single-use; refuses on missing /
//!      expired; one opened for another member is unknown). The challenge must appear **both** at
//!      `proof.challenge` (what the published task names) and at
//!      top-level `nonce` (what the holder's signature actually
//!      covers) — see step 1a in [`assert_inner`] for why one
//!      without the other is not a binding at all.
//!    - Verify the VP's `DataIntegrityProof` against the
//!      member's resolved `#key-0`.
//!    - Verify each embedded credential as a join does: the issuer's
//!      proof, the validity window, the revocation status, and that the
//!      member is its subject. One that fails is left out with a
//!      warning, so every credential the policy reads has verified.
//!      A witness credential may instead be about a relationship DID the
//!      member proves it controls (0.3 `relationshipProofs`,
//!      [`crate::credentials::relationship_proof`]); neither that proof nor
//!      the link it shows is stored, audited or logged.
//!    - Run `extract_vp_claims` (Phase 2 M2.6) → policy input.
//!    - Eval `personhood.rego` (Phase 4 M4.2.1 default). On
//!      `deny` → 403 with stable reason `personhood-policy-denied`.
//!    - Flip `Member.personhood = true`,
//!      `personhood_asserted_at = now`. Per D2 review, the VP
//!      itself is **not persisted** — verified then discarded.
//!    - Re-mint VMC with `personhood: true` (reuse status-list
//!      slot, mirror M2.13 renewal's pattern).
//!    - Emit `PersonhoodAsserted { vmc_id, asserted_at }`.
//!
//! 3. `vtc/members/personhood/revoke/0.1` — admin or self revoke.
//!    Idempotent no-op if already `false`. Flips flag + clears
//!    asserted_at + re-mints VMC with `personhood: false` +
//!    emits `PersonhoodRevoked { vmc_id, reason: "admin"|"self" }`.
//!
//! ## Auth model
//!
//! - **Challenge**: a current member for themselves, or a holder of
//!   `vtc.credentials.issue` for another member (the in-person ceremony) —
//!   the proof signer's ACL row (VTI-B140). The challenge is bound to the
//!   subject DID; downstream assert checks the bind.
//! - **Assert**: any current member. Both admin and the
//!   subject member can mint a challenge + send the assert
//!   (operators who want stricter "only admin can assert"
//!   semantics layer this in `personhood.rego`).
//! - **Revoke**: Admin OR the signer's own DID matches the subject.
//!   Self-revoke is canonical (RTBF-style "I no longer want this
//!   claim asserted").
//!
//! ## Signed documents, every transport
//!
//! All three verbs are routed by the Trust Task dispatcher
//! (`trust_tasks::member_tasks`), so a member client that speaks DIDComm,
//! TSP or HTTPS `/trust-tasks` can run the ceremony — none has a bearer REST
//! route of its own. [`challenge_inner`], [`assert_inner`] and
//! [`revoke_inner`] are the shared operations every transport calls; the
//! caller-identity gate is the document's proof signer throughout.

use crate::clock;
use std::sync::Arc;
use std::time::SystemTime;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_vc::VerifiableCredential;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use tracing::{error, info, warn};
use uuid::Uuid;
use vtc_audit::{AuditEvent, PersonhoodAssertedData, PersonhoodRevokedData};
use vti_common::error::AppError;

use crate::acl::get_acl_entry;
use crate::credentials::relationship_proof::{Assertion, RelationshipProof, entry_for};
use crate::credentials::witness::{OutcomeEvidence, WitnessBinding};
use crate::credentials::{
    CredentialStatusRef, RoleVacParams, VmcParams, build_role_vac, build_vmc,
};
use crate::error::TaskError;
use crate::members::{get_member, match_code};
use crate::policy::{
    PolicyPurpose, compile as compile_policy, evaluate as evaluate_policy,
    extract::extract_vp_claims, get_active_policy_id, get_policy,
};
use crate::server::AppState;
use crate::status_list;

use vti_specs::vtc::members::personhood as personhood_spec;

/// `vtc/members/personhood/challenge:notFound` — no member with that DID.
pub const CHALLENGE_ERR_NOT_FOUND: &str =
    personhood_spec::challenge::v0_1::error_codes::NOT_FOUND.code;
/// `vtc/members/personhood/assert:notFound` — no member with that DID.
pub const ASSERT_ERR_NOT_FOUND: &str = personhood_spec::assert::v0_3::error_codes::NOT_FOUND.code;
/// `vtc/members/personhood/assert:challengeExpired` — the challenge is
/// unknown or expired.
pub const ASSERT_ERR_CHALLENGE_EXPIRED: &str =
    personhood_spec::assert::v0_3::error_codes::CHALLENGE_EXPIRED.code;
/// `vtc/members/personhood/assert:presentationInvalid` — the VP failed
/// verification, its holder is not `did`, or the personhood policy refused it.
pub const ASSERT_ERR_PRESENTATION_INVALID: &str =
    personhood_spec::assert::v0_3::error_codes::PRESENTATION_INVALID.code;
/// `vtc/members/personhood/revoke:notFound` — no member with that DID.
pub const REVOKE_ERR_NOT_FOUND: &str = personhood_spec::revoke::v0_1::error_codes::NOT_FOUND.code;

/// Challenge TTL — 10 minutes. Matches the rotation flow.
const CHALLENGE_TTL_SECS: i64 = 10 * 60;

/// Storage prefix for personhood challenge rows in
/// `passkey_ks`. Co-tenanting with the passkey keyspace
/// avoids a separate AppState field for short-lived state
/// (same pattern as rotation challenges).
pub(super) const CHALLENGE_PREFIX: &[u8] = b"personhood_chal:";

// ---------------------------------------------------------------------------
// Persisted challenge
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersonhoodChallenge {
    id: Uuid,
    /// Bound to the path-DID at mint time. The assert handler
    /// refuses if the path-DID on the assert URL doesn't match.
    member_did: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    expires_at: SystemTime,
}

fn challenge_key(id: Uuid) -> Vec<u8> {
    let mut k = CHALLENGE_PREFIX.to_vec();
    k.extend_from_slice(id.to_string().as_bytes());
    k
}

async fn store_challenge(
    state: &AppState,
    challenge: &PersonhoodChallenge,
) -> Result<(), AppError> {
    let key = String::from_utf8(challenge_key(challenge.id))
        .map_err(|e| AppError::Internal(format!("personhood key encoding broke: {e}")))?;
    state.passkey_ks.insert(key, challenge).await
}

/// Read and remove a challenge in one step: of any number of assertions made
/// with it at once, one gets it.
///
/// A challenge opened for another member is unknown to this one, and is left for
/// the member it belongs to.
async fn take_challenge(
    state: &AppState,
    id: Uuid,
    member_did: &str,
) -> Result<Option<PersonhoodChallenge>, AppError> {
    let key = challenge_key(id);
    let held: Option<PersonhoodChallenge> = state.passkey_ks.get(key.clone()).await?;
    if held.is_none_or(|c| c.member_did != member_did) {
        return Ok(None);
    }
    let Some(bytes) = state.passkey_ks.take_raw(key).await? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| AppError::Internal(format!("PersonhoodChallenge decode: {e}")))
}

// ---------------------------------------------------------------------------
// Challenge endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[derive(utoipa::ToSchema)]
#[schema(as = PersonhoodChallengeResponse)]
pub struct ChallengeResponse {
    pub challenge_id: Uuid,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: SystemTime,
    /// Vendor-namespaced extension members (SPEC §4.5.1). Carries
    /// [`match_code::MATCH_CODE_EXT_KEY`] — the eight characters the
    /// admin and the member read to each other to confirm they are
    /// looking at the same ceremony. See [`crate::members::match_code`]
    /// for why the code rides here rather than as a top-level field.
    pub ext: JsonValue,
}

/// Mint a personhood challenge for `member_did`.
///
/// Transport-free so both front ends share one implementation: the REST
/// route above, and the `members/personhood/challenge` Trust Task the
/// messaging dispatcher routes. A member on DIDComm or TSP is running
/// the same ceremony as a member on REST, and a divergence between the
/// two would be a security difference nothing tests.
pub(crate) async fn challenge_inner(
    state: &AppState,
    member_did: &str,
) -> Result<ChallengeResponse, TaskError> {
    vti_common::identifier::validate_did("did", member_did)?;
    // Member must exist — minting a challenge for a non-member
    // is operator-confusing and serves no purpose.
    let _ = get_acl_entry(&state.acl_ks, member_did)
        .await?
        .ok_or_else(|| {
            TaskError::declared(
                CHALLENGE_ERR_NOT_FOUND,
                AppError::NotFound(format!("no ACL row for {member_did}")),
            )
        })?;

    let id = Uuid::new_v4();
    let expires_at = SystemTime::now() + clock::seconds(CHALLENGE_TTL_SECS);
    let chal = PersonhoodChallenge {
        id,
        member_did: member_did.to_string(),
        expires_at,
    };
    store_challenge(state, &chal).await?;

    // Derived, not stored: any holder of the challenge id computes the
    // same code, so there is nothing here to persist or to check later.
    let code = match_code::derive(id);

    info!(
        member_did = %member_did,
        challenge_id = %id,
        // The code is a function of the challenge id, which is already
        // on this line — logging it leaks nothing further, and an
        // operator reading the journal can see what the member was
        // asked to confirm.
        match_code = %code,
        "personhood challenge minted"
    );

    Ok(ChallengeResponse {
        challenge_id: id,
        expires_at,
        ext: json!({ match_code::MATCH_CODE_EXT_KEY: code }),
    })
}

// ---------------------------------------------------------------------------
// Assert endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[derive(utoipa::ToSchema)]
pub struct AssertResponse {
    pub did: String,
    pub personhood: bool,
    pub vmc: JsonValue,
    pub role_vac: JsonValue,
}

/// Verify a personhood presentation and, if the active policy allows it,
/// set the flag and re-issue the member's credentials.
///
/// Transport-free, for the same reason as [`challenge_inner`]: the REST
/// route and the `members/personhood/assert` Trust Task must be the same
/// ceremony, not two implementations that agree today.
///
/// `relationship_proofs` is `assert/0.3`'s member; for an `assert/0.2` document
/// it is empty, and a witness credential then counts only about `member_did`.
///
/// Note what is deliberately *not* a parameter — the caller's identity.
/// `assert/0.3` §Authorization makes the presentation the gate: holder
/// equality binds the assertion to the party it is about, and the
/// single-use challenge binds it to this exchange. Neither is a claim
/// about who delivered the bytes, so a relaying transport does not get a
/// say here.
pub(crate) async fn assert_inner(
    state: &AppState,
    member_did: &str,
    presentation: &JsonValue,
    evidence: &[OutcomeEvidence],
    relationship_proofs: &[RelationshipProof],
) -> Result<AssertResponse, TaskError> {
    vti_common::identifier::validate_did("did", member_did)?;
    // Load Member row first — `404` for an unknown subject
    // is the most actionable failure mode.
    let member = get_member(&state.members_ks, member_did)
        .await?
        .ok_or_else(|| {
            TaskError::declared(
                ASSERT_ERR_NOT_FOUND,
                AppError::NotFound(format!("no Member row for {member_did}")),
            )
        })?;

    // `presentationInvalid` covers everything wrong with the presentation
    // itself: no challenge or nonce in it, a holder that is absent or not
    // `did`, a proof that does not verify, and a policy refusal (steps 1a to
    // 3 and 6).
    let presentation_invalid =
        |e: AppError| TaskError::declared(ASSERT_ERR_PRESENTATION_INVALID, e);

    // 1. Extract + consume the challenge before any daemon-
    //    config checks so malformed callers can't observe a
    //    500 (which would otherwise mask their own bad input).
    let challenge_str = presentation
        .get("proof")
        .ok_or_else(|| AppError::Validation("presentation missing proof block".into()))
        .and_then(proof_challenge)
        .map_err(presentation_invalid)?;

    // 1a. The challenge must also appear **inside the signed body**.
    //
    // `assert/0.1` §Authorization says the challenge binding "establishes
    // that this presentation was made for this exchange, and is what stops
    // one captured and replayed into another". W3C Data Integrity gets that
    // by canonicalising the proof options alongside the document, so
    // `challenge` is signed — but `affinidi_data_integrity`'s
    // `DataIntegrityProof` has no `challenge` field, and
    // [`verify_vp_proof`] verifies over the VP with the whole `proof` block
    // removed. So `proof.challenge` alone is **unsigned**: anyone holding a
    // captured VP could mint a fresh challenge for that member, swap the
    // value in, and replay it — the signature would still verify, because
    // it never covered the challenge.
    //
    // Requiring the same value at top-level `nonce` closes that. `nonce` is
    // outside the proof block, so it *is* covered by the holder's
    // signature, and it is the field `vta_sdk::vp::build_di_vp` already
    // emits. A presentation is now bound to its exchange by something the
    // holder actually signed.
    let nonce = presentation
        .get("nonce")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            presentation_invalid(AppError::Validation(
                "presentation missing `nonce` — the challenge must appear inside the signed \
                 body, not only in the unsigned proof block"
                    .into(),
            ))
        })?;
    if nonce != challenge_str {
        return Err(presentation_invalid(AppError::Validation(
            "the presentation's nonce is not its proof.challenge — the signed and unsigned \
             copies of the challenge disagree"
                .into(),
        )));
    }
    // 1b. Its size, before anything it names is fetched and before the
    //     challenge is spent, so a smaller one can be sent with the same.
    refuse_oversized(presentation).map_err(presentation_invalid)?;
    // Unknown, already spent, opened for another member and expired are all
    // `challengeExpired`: the remedy is the same — open a new
    // personhood/challenge — and the first three are answered alike, so nobody
    // learns that a challenge is somebody else's.
    let chal = match challenge_str.parse() {
        Ok(id) => take_challenge(state, id, member_did).await?,
        // Not an identifier this community mints.
        Err(_) => None,
    }
    .ok_or_else(|| {
        TaskError::declared(
            ASSERT_ERR_CHALLENGE_EXPIRED,
            AppError::Validation("challenge not found or already consumed".into()),
        )
    })?;
    if SystemTime::now() > chal.expires_at {
        return Err(TaskError::declared(
            ASSERT_ERR_CHALLENGE_EXPIRED,
            AppError::Validation("challenge expired".into()),
        ));
    }

    // 2. Verify the VP's holder field matches. `assert/0.1`
    //    §Authorization: holder equality is what establishes that the
    //    assertion is about the party making it, and it does not
    //    substitute for the challenge binding above — a consumer
    //    checking only one of the two accepts either replays or
    //    assertions made on someone else's behalf.
    let holder = presentation
        .get("holder")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            presentation_invalid(AppError::Validation("presentation missing holder".into()))
        })?;
    if holder != member_did {
        return Err(presentation_invalid(AppError::Validation(format!(
            "presentation holder ({holder}) != subject DID ({member_did})"
        ))));
    }

    // Daemon-side prerequisites now that caller input is
    // validated. 500-class failures (resolver / signer /
    // audit_writer absent) only fire after we know the
    // request itself is well-formed.
    let audit_writer = state
        .audit_writer
        .as_ref()
        .ok_or_else(|| AppError::Internal("audit_writer not initialised".into()))?;
    let signer = state
        .credential_signer
        .as_ref()
        .ok_or_else(|| AppError::Internal("credential signer not configured".into()))?;
    let issuer = crate::credentials::Issuer::of(state).await?;
    let resolver = state.did_resolver.as_ref().cloned().ok_or_else(|| {
        AppError::Internal("DID resolver not configured — personhood assert requires it".into())
    })?;

    // 3. Verify the VP's data-integrity proof against the
    //    member's resolved #key-0.
    verify_vp_proof(presentation, member_did, &resolver)
        .await
        .map_err(|e| {
            presentation_invalid(AppError::Forbidden(format!(
                "personhood-proof-invalid: {e}"
            )))
        })?;

    // 5. A statement under a predicate this community does not accept is
    //    refused, not handed to the policy as a generic statement (fail closed).
    reject_unaccepted_statements(state, &extract_vp_claims(presentation))
        .await
        .map_err(presentation_invalid)?;
    // 5a. The policy input: the credentials that verify, with the host's
    //     witness binding verdict attached. Everything below reads this, never
    //     the presentation.
    let Projection {
        vp_claims,
        findings,
    } = policy_projection(
        state,
        Assertion {
            community: signer.issuer_did(),
            member: member_did,
            challenge: challenge_str,
        },
        presentation,
        evidence,
        relationship_proofs,
    )
    .await;

    // 6. Run personhood.rego.
    let allow =
        evaluate_personhood_assert(state, member_did, signer.issuer_did(), &vp_claims).await?;
    if !allow {
        return Err(presentation_invalid(AppError::Forbidden(format!(
            "personhood-policy-denied: active personhood.rego rejected the assertion{}",
            findings_text(&findings)
        ))));
    }

    // 6a. One membership per person, when this community's governance says so.
    //
    // The switch is the community's own `personhood.singleMembership`
    // declaration, which is deliberate: the declaration and the enforcement
    // are the same flag, so a community cannot publish the claim without the
    // daemon starting to check it. DTG Credentials makes PHC status a
    // governance determination; this makes the governance determination
    // load-bearing rather than decorative.
    //
    // Runs after the policy, not before. The policy decides whether the
    // evidence is acceptable at all, and asking "has this person been here
    // before" about evidence that was about to be rejected would leak whether
    // a pseudonym is claimed to anyone who can present anything.
    enforce_single_membership(state, member_did, signer.issuer_did(), &vp_claims).await?;

    // 7. Reuse the member's status-list slot, or reserve one (R2.1): held
    //    pending until the member row naming it is stored, settled on a
    //    failure — released if the VTA signed nothing, kept (bit set) if it
    //    may have. The `list_credential_id` read here is immutable.
    let sl_state = status_list::get_state(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await?
    .ok_or_else(|| AppError::Internal("revocation status list not initialised".into()))?;
    let signed_before = issuer.vta_signatures();
    let (slot, reservation) = match member.status_list_index {
        Some(s) => (s, None),
        None => {
            let Some(r) = status_list::pending::Reservation::try_take(
                &state.status_lists_ks,
                affinidi_status_list::StatusPurpose::Revocation,
            )
            .await?
            else {
                return Err(AppError::Internal(
                    "revocation status list is full — cannot allocate slot".into(),
                )
                .into());
            };
            (r.slot(), Some(r))
        }
    };
    let status_ref = CredentialStatusRef::revocation(sl_state.list_credential_id.clone(), slot);

    let now = SystemTime::now();
    let vmc_id = format!("urn:uuid:{}", Uuid::new_v4());
    let vac_id = format!("urn:uuid:{}", Uuid::new_v4());
    let minted: Result<_, AppError> = async {
        let vmc = build_vmc(
            &issuer,
            VmcParams::new(member_did)
                .with_id(vmc_id.clone())
                .with_status_ref(status_ref)
                .with_personhood(true),
        )
        .await?;
        let acl_row = get_acl_entry(&state.acl_ks, member_did)
            .await?
            .ok_or_else(|| AppError::Internal("ACL row disappeared mid-assert".into()))?;
        let role_vac = build_role_vac(
            &issuer,
            RoleVacParams::new(member_did, acl_row.role.clone()).with_id(vac_id.clone()),
        )
        .await?;
        let vmc_value = serde_json::to_value(&vmc)
            .map_err(|e| AppError::Internal(format!("serialise VMC: {e}")))?;
        let role_vac_value = serde_json::to_value(&role_vac)
            .map_err(|e| AppError::Internal(format!("serialise role VAC: {e}")))?;
        Ok((vmc_value, role_vac_value))
    }
    .await;
    let (vmc_value, role_vac_value) = match minted {
        Ok(x) => x,
        Err(e) => {
            if let Some(r) = reservation {
                r.settle(issuer.vta_signatures() > signed_before).await;
            }
            return Err(e.into());
        }
    };

    // 8. Update Member row, re-read under the members edit lock.
    // Keep the bodies, not just the ids — see [`crate::members::Member::current_vmc`].
    // Asserting or revoking personhood re-mints the grant (the flag is a claim on
    // it), so the digest changes and the acknowledgement bound to the previous
    // grant no longer matches: `record_issued_credentials` drops it, leaving the
    // member visibly owing a fresh one.
    //
    // From here the row's write settles a reserved slot: it completes even if
    // the request is cancelled, and the boot sweep finds its owner.
    let reserved = reservation.map(|r| {
        r.hand_over();
        slot
    });
    let edited = crate::members::storage::edit_member(&state.members_ks, member_did, |m| {
        m.personhood = true;
        m.personhood_asserted_at = Some(now);
        m.status_list_index = Some(slot);
        m.record_issued_credentials(vmc_value.clone(), role_vac_value.clone());
        true
    })
    .await
    .and_then(|m| {
        m.ok_or_else(|| AppError::Conflict("the member left while this was in progress".into()))
    });
    if let Some(slot) = reserved {
        match &edited {
            // Signed and not recorded: kept, since the credentials name it.
            Err(_) => {
                status_list::settle_unissued(
                    &state.status_lists_ks,
                    affinidi_status_list::StatusPurpose::Revocation,
                    slot,
                    &sl_state.list_credential_id,
                    true,
                )
                .await;
            }
            Ok(_) => {
                status_list::confirm_issued(
                    &state.status_lists_ks,
                    affinidi_status_list::StatusPurpose::Revocation,
                    slot,
                )
                .await;
            }
        }
    }
    edited?;

    // 9. Audit.
    audit_writer
        .write(
            member_did,
            Some(member_did),
            AuditEvent::PersonhoodAsserted(PersonhoodAssertedData {
                vmc_id: vmc_id.clone(),
                asserted_at: rfc3339(now),
            }),
        )
        .await?;

    info!(member_did = %member_did, "personhood asserted");

    Ok(AssertResponse {
        did: member_did.to_string(),
        personhood: true,
        vmc: vmc_value,
        role_vac: role_vac_value,
    })
}

// ---------------------------------------------------------------------------
// Revoke endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[derive(utoipa::ToSchema)]
#[schema(as = PersonhoodRevokeResponse)]
pub struct RevokeResponse {
    pub did: String,
    pub personhood: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmc: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_vac: Option<JsonValue>,
}

/// Which of the two parties `personhood/revoke` admits is acting. Decided by
/// the door from what it authenticated — the proof signer's ACL row — and
/// recorded on the audit envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RevokeCapacity {
    /// The subject revoking their own personhood.
    Subject,
    /// An administrator revoking another member's.
    Admin,
}

/// Revoke `member_did`'s personhood — the operation behind the
/// `vtc/members/personhood/revoke/0.1` Trust Task. Revoking has no bearer
/// REST route: it is a signed document only, reached over TSP, DIDComm or
/// HTTPS `/trust-tasks`. The door has already established that `actor_did`
/// acts in `capacity`.
pub(crate) async fn revoke_inner(
    state: &AppState,
    actor_did: &str,
    member_did: &str,
    capacity: RevokeCapacity,
) -> Result<RevokeResponse, TaskError> {
    let member_did = member_did.to_string();
    let reason = match capacity {
        RevokeCapacity::Subject => "self",
        RevokeCapacity::Admin => "admin",
    };

    let audit_writer = state
        .audit_writer
        .as_ref()
        .ok_or_else(|| AppError::Internal("audit_writer not initialised".into()))?;
    state
        .credential_signer
        .as_ref()
        .ok_or_else(|| AppError::Internal("credential signer not configured".into()))?;
    let issuer = crate::credentials::Issuer::of(state).await?;

    let member = get_member(&state.members_ks, &member_did)
        .await?
        .ok_or_else(|| {
            TaskError::declared(
                REVOKE_ERR_NOT_FOUND,
                AppError::NotFound(format!("no Member row for {member_did}")),
            )
        })?;

    // Idempotent no-op if already false.
    if !member.personhood {
        return Ok(RevokeResponse {
            did: member_did,
            personhood: false,
            vmc: None,
            role_vac: None,
        });
    }

    // Mint a fresh VMC + role VAC carrying personhood: false.
    let slot = member
        .status_list_index
        .ok_or_else(|| AppError::Internal("Member row has no status_list_index".into()))?;
    let sl_state = status_list::get_state(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await?
    .ok_or_else(|| AppError::Internal("revocation status list not initialised".into()))?;
    let status_ref = CredentialStatusRef::revocation(sl_state.list_credential_id.clone(), slot);

    let vmc_id = format!("urn:uuid:{}", Uuid::new_v4());
    let vmc = build_vmc(
        &issuer,
        VmcParams::new(&member_did)
            .with_id(vmc_id.clone())
            .with_status_ref(status_ref)
            .with_personhood(false),
    )
    .await?;
    let vac_id = format!("urn:uuid:{}", Uuid::new_v4());
    let acl_row = get_acl_entry(&state.acl_ks, &member_did)
        .await?
        .ok_or_else(|| AppError::Internal("ACL row disappeared mid-revoke".into()))?;
    let role_vac = build_role_vac(
        &issuer,
        RoleVacParams::new(&member_did, acl_row.role.clone()).with_id(vac_id.clone()),
    )
    .await?;

    // Keep the bodies, not just the ids — see [`crate::members::Member::current_vmc`].
    // Asserting or revoking personhood re-mints the grant (the flag is a claim on
    // it), so the digest changes and the acknowledgement bound to the previous
    // grant no longer matches: `record_issued_credentials` drops it, leaving the
    // member visibly owing a fresh one.
    let vmc_value = serde_json::to_value(&vmc)
        .map_err(|e| AppError::Internal(format!("serialise VMC: {e}")))?;
    let role_vac_value = serde_json::to_value(&role_vac)
        .map_err(|e| AppError::Internal(format!("serialise role VAC: {e}")))?;
    crate::members::storage::edit_member(&state.members_ks, &member_did, |m| {
        m.personhood = false;
        m.personhood_asserted_at = None;
        m.record_issued_credentials(vmc_value, role_vac_value);
        true
    })
    .await?
    .ok_or_else(|| AppError::Conflict("the member left while this was in progress".into()))?;

    audit_writer
        .write(
            actor_did,
            Some(&member_did),
            AuditEvent::PersonhoodRevoked(PersonhoodRevokedData {
                vmc_id: Some(vmc_id),
                reason: reason.into(),
            }),
        )
        .await?;

    info!(member_did = %member_did, reason, "personhood revoked");

    Ok(RevokeResponse {
        did: member_did,
        personhood: false,
        vmc: Some(
            serde_json::to_value(&vmc)
                .map_err(|e| AppError::Internal(format!("serialise VMC: {e}")))?,
        ),
        role_vac: Some(
            serde_json::to_value(&role_vac)
                .map_err(|e| AppError::Internal(format!("serialise VAC: {e}")))?,
        ),
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The one challenge a presentation's `proof` states. A holder with two keys
/// signs with both, so `proof` may be a proof set; every proof in it must then
/// state the same challenge.
fn proof_challenge(proof: &JsonValue) -> Result<&str, AppError> {
    let proofs = match proof {
        JsonValue::Array(set) => set.as_slice(),
        one => std::slice::from_ref(one),
    };
    let mut stated = proofs
        .iter()
        .map(|p| p.get("challenge").and_then(JsonValue::as_str));
    let missing = || AppError::Validation("proof.challenge missing or not a string".into());
    let first = stated.next().flatten().ok_or_else(missing)?;
    for other in stated {
        if other.ok_or_else(missing)? != first {
            return Err(AppError::Validation(
                "the presentation's proofs state different challenges".into(),
            ));
        }
    }
    Ok(first)
}

/// Verify the VP's data-integrity proof against the holder's
/// resolved `#key-0`. Mirrors the recognition::verify pattern
/// (the cross-community recognition flow does the same dance).
async fn verify_vp_proof(
    vp: &JsonValue,
    holder_did: &str,
    resolver: &DIDCacheClient,
) -> Result<(), String> {
    let proof_value = vp
        .get("proof")
        .ok_or_else(|| "missing proof block".to_string())?;
    // A proof SET.
    let proofs = crate::credentials::proof_set::proof_set(proof_value)
        .map_err(|e| format!("parse proof: {e}"))?;

    // Strip the proof for verification (data-integrity
    // canonicalises over the doc-without-proof).
    let mut vp_without_proof = vp.clone();
    if let Some(obj) = vp_without_proof.as_object_mut() {
        obj.remove("proof");
    }

    // Each proof is bound to the holder, and its key resolved for the purpose
    // the proof declares — a presentation proves control of the holder DID,
    // so that purpose must be `authentication` (VTI-KEY-022). Looking the
    // method up in `verificationMethod` alone would accept a key the holder
    // published for key agreement, or authorised only for assertions.
    let vm_resolver = crate::credentials::vm_resolver::DidVmResolver::new(Some(resolver.clone()));
    let mut outcomes: Vec<(String, Result<(), String>)> = Vec::with_capacity(proofs.len());
    for proof in &proofs {
        let did = crate::credentials::proof_set::proof_signer_did(proof).to_string();
        let r = match crate::credentials::vm_resolver::check_issuer_binding(
            &proof.verification_method,
            holder_did,
        ) {
            Err(e) => Err(e.to_string()),
            Ok(()) => {
                crate::credentials::proof_set::verify_one(
                    proof,
                    &vp_without_proof,
                    &vm_resolver,
                    vti_common::auth::ProofPurpose::Authentication,
                )
                .await
            }
        };
        outcomes.push((did, r));
    }

    crate::credentials::proof_set::accept_all(&outcomes).map_err(|e| format!("verify: {e}"))?;
    Ok(())
}

/// Refuse a projection carrying a credential that shows a predicate this
/// community has not registered, or a statement that shows none, by the rule a
/// join is held to ([`StatementRule`](crate::credentials::statement_rule::StatementRule)).
/// The accept list fails closed; what it does not name is never evidence here.
async fn reject_unaccepted_statements(
    state: &AppState,
    vp_claims: &JsonValue,
) -> Result<(), AppError> {
    let statements = crate::credentials::statement_rule::StatementRule::load(state).await?;
    for credential in vp_claims
        .get("credentials")
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(refusal) = statements.document_refusal(credential) {
            return Err(AppError::Validation(format!(
                "personhood-predicate-not-accepted: a presented credential {refusal}"
            )));
        }
    }
    Ok(())
}

/// Refuse a presentation past what one assertion may carry: the size and the
/// numbers of credentials and of witness statements a join presentation is held
/// to. Reads the document only.
fn refuse_oversized(presentation: &JsonValue) -> Result<(), AppError> {
    let size = serde_json::to_vec(presentation)
        .map_err(|e| AppError::Internal(format!("presentation serialize: {e}")))?
        .len();
    if size > crate::join::JOIN_REQUEST_VP_MAX_BYTES {
        return Err(AppError::Validation(format!(
            "the presentation exceeds {} bytes (got {size})",
            crate::join::JOIN_REQUEST_VP_MAX_BYTES
        )));
    }
    crate::join::refuse_excess_credentials([presentation]).map_err(AppError::Validation)?;
    crate::credentials::witness::refuse_excess_witness_statements(
        presentation
            .get("verifiableCredential")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten(),
    )
}

/// Whether `vc` names this community as its issuer and was left out because
/// its status could not be read: the VTC cannot reach its own status list, and
/// no member can mend that.
fn own_status_unread(vc: &JsonValue, community_did: &str, reason: &str) -> bool {
    let issuer = &vc["issuer"];
    reason == crate::join::criteria::STATUS_UNREAD
        && issuer.as_str().or_else(|| issuer["id"].as_str()) == Some(community_did)
}

/// What the host found about one witness credential (VWC) of a presentation that
/// did not satisfy the policy. Told to the member with the credential's place in
/// the presentation, and nothing else: no DID, and nothing about another person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Finding {
    // Left out: the policy never read it.
    NotVerified,
    StatusUnread,
    AboutAnotherDid,
    ProofForAnotherUse,
    ProofNotVerified,
    UntrustedWitness,
    NoOutcomeEvidence,
    OutcomeInvalid,
    // Read by the policy, with a verdict other than `bound`.
    EdgeNotHeld,
    NoEdgeNamed,
}

impl Finding {
    /// What there is to say about a credential with this verdict; nothing when
    /// it is `bound`.
    fn of(binding: &WitnessBinding) -> Option<Self> {
        match binding {
            WitnessBinding::Bound { .. } => None,
            WitnessBinding::UntrustedWitness => Some(Self::UntrustedWitness),
            WitnessBinding::NoOutcomeEvidence => Some(Self::NoOutcomeEvidence),
            WitnessBinding::OutcomeInvalid => Some(Self::OutcomeInvalid),
            // One finding for both: which edges other people have here is not
            // for this member.
            WitnessBinding::SubjectMismatch { .. } | WitnessBinding::Unresolved => {
                Some(Self::EdgeNotHeld)
            }
            WitnessBinding::Absent | WitnessBinding::Malformed => Some(Self::NoEdgeNamed),
        }
    }

    /// Whether the policy reads the credential all the same.
    fn reaches_policy(self) -> bool {
        matches!(self, Self::EdgeNotHeld | Self::NoEdgeNamed)
    }

    fn text(self) -> &'static str {
        match self {
            Self::NotVerified => {
                "did not count: its signature, its dates or its status is not good"
            }
            Self::StatusUnread => "did not count: its status could not be read",
            Self::AboutAnotherDid => {
                "did not count: it is about a DID that is not the member's, and no relationship \
                 proof for it came with the assertion"
            }
            Self::ProofForAnotherUse => {
                "did not count: the relationship proof for it was made for another community, \
                 member, challenge or DID"
            }
            Self::ProofNotVerified => "did not count: the relationship proof for it did not verify",
            Self::UntrustedWitness => "did not count: its witness is not one this community trusts",
            Self::NoOutcomeEvidence => {
                "did not count: no outcome evidence for its witnessing session came with it"
            }
            Self::OutcomeInvalid => {
                "did not count: the outcome evidence for its witnessing session does not match it"
            }
            Self::EdgeNotHeld => {
                "was read, but it names no relationship credential of its subject that this \
                 community holds"
            }
            Self::NoEdgeNamed => "was read, but it names no relationship credential",
        }
    }
}

/// The findings as the tail of a refusal, each by the credential's place in the
/// presentation, counted from 1.
fn findings_text(findings: &[(usize, Finding)]) -> String {
    findings
        .iter()
        .map(|(n, finding)| format!("; credential {} {}", n + 1, finding.text()))
        .collect()
}

/// A presentation held to only the credentials that verify.
struct Verified<'p> {
    presentation: JsonValue,
    /// One for each credential kept, in order: its place in the presentation as
    /// received, and the relationship proof it still rests on.
    kept: Vec<(usize, Option<&'p RelationshipProof>)>,
    /// The witness credentials left out.
    findings: Vec<(usize, Finding)>,
}

/// `presentation` with only the credentials that verify, each held to what a
/// credential in a join request is held to
/// ([`verify_one_credential`](crate::join::criteria::verify_one_credential)):
/// the issuer's proof, the validity window, the revocation status, and that
/// the member is its subject.
///
/// A witness credential may be about a relationship DID instead, where a
/// relationship proof made for this assertion names both. That proof is not
/// checked here: the credential comes back with it ([`Verified::kept`]).
///
/// As at a join, one that fails is left out and logged, not a reason to refuse
/// the rest: the decision is made on what did verify. Of one that is about
/// another DID the log names the issuer of a witness credential and no more:
/// that DID may be a relationship DID of the member, and which is not kept.
async fn verified_presentation<'p>(
    assertion: Assertion<'_>,
    presentation: &JsonValue,
    relationship_proofs: &'p [RelationshipProof],
    resolver: &dyn vti_common::auth::PurposeVmResolver,
    fetcher: &dyn crate::recognition::StatusListFetcher,
    now: SystemTime,
) -> Verified<'p> {
    let member_did = assertion.member;
    let mut verified = Vec::new();
    let mut kept = Vec::new();
    let mut findings = Vec::new();
    for (n, vc) in presentation
        .get("verifiableCredential")
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, v)| v.is_object())
    {
        let is_witness = crate::credentials::witness::is_witness_statement(vc);
        let about_another = vc
            .pointer("/credentialSubject/id")
            .and_then(JsonValue::as_str)
            .filter(|s| !crate::credentials::exchange::same_did(s, member_did));
        let mut rests_on = None;
        if let Some(subject) = about_another {
            let left_out = match entry_for(relationship_proofs, vc) {
                Some(entry) if is_witness => {
                    rests_on = Some(entry);
                    entry
                        .did_for(assertion, subject)
                        .is_none()
                        .then_some(Finding::ProofForAnotherUse)
                }
                _ => Some(Finding::AboutAnotherDid),
            };
            if let Some(finding) = left_out {
                if is_witness {
                    findings.push((n, finding));
                }
                log_left_out(member_did, vc, is_witness);
                continue;
            }
        }
        match crate::join::criteria::verify_one_credential(
            vc,
            about_another.unwrap_or(member_did),
            resolver,
            fetcher,
            now,
        )
        .await
        {
            Ok(_) => {
                verified.push(vc.clone());
                kept.push((n, rests_on));
            }
            Err(reason) => {
                if is_witness {
                    let finding = if reason == crate::join::criteria::STATUS_UNREAD {
                        Finding::StatusUnread
                    } else {
                        Finding::NotVerified
                    };
                    findings.push((n, finding));
                }
                if about_another.is_some() {
                    log_left_out(member_did, vc, is_witness);
                } else {
                    warn!(
                        member = %member_did,
                        credential = vc.get("id").and_then(JsonValue::as_str).unwrap_or("<no id>"),
                        %reason,
                        "presented credential did not verify — it is no personhood evidence"
                    );
                }
                if own_status_unread(vc, assertion.community, &reason) {
                    error!(
                        list = vc
                            .pointer("/credentialStatus/statusListCredential")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("<none>"),
                        "this community's own status list could not be read, so no identity \
                         check it issued counts and members see only a refusal: this host must \
                         reach the list's address over https, at a public IP address — check its \
                         DNS and outbound access"
                    );
                }
            }
        }
    }
    let mut out = presentation.clone();
    if let Some(vp) = out.as_object_mut() {
        vp.insert("verifiableCredential".into(), JsonValue::Array(verified));
    }
    Verified {
        presentation: out,
        kept,
        findings,
    }
}

/// Log that a credential about a DID other than the member's was left out,
/// without that DID or anything the credential could be found by.
fn log_left_out(member_did: &str, vc: &JsonValue, is_witness: bool) {
    let witness = crate::credentials::witness::credential_issuer(vc)
        .filter(|_| is_witness)
        .unwrap_or("<not a witness credential>");
    warn!(
        member = %member_did,
        witness,
        "a presented credential about a DID other than the member's is no personhood evidence"
    );
}

/// What the personhood policy reads, and what the host found about the witness
/// credentials that are not settled evidence.
struct Projection {
    vp_claims: JsonValue,
    findings: Vec<(usize, Finding)>,
}

/// The `vp_claims` the personhood policy reads: the canonical projection of
/// the credentials that verify ([`verified_presentation`]), plus the host's
/// [`WitnessBinding`](crate::credentials::witness::WitnessBinding) verdict on
/// every `witnessed/1` statement in it. No policy is handed a claim nobody
/// checked, so one that compares an `issuer` compares the DID whose key signed.
///
/// Without the verdict the default policy could only ask whether a
/// witness credential had a non-empty issuer — a question anyone can answer
/// yes to — and admit personhood on a witness that witnessed nothing, or an
/// edge this community has never seen (#1068). The verdict is computed here,
/// where the relationships keyspace is in hand, for the same reason the join
/// path computes it at presentation: the policy branches on a settled state
/// instead of doing cryptography, and DTG Credentials Security Considerations
/// 6 (*Digest integrity*) makes recomputing the digest against the referenced
/// edge credential the verifier's job.
///
/// A `witnessed/1` statement counts only from a witness this community trusts
/// ([`crate::credentials::trusted_witnesses`]) and only with the outcome
/// evidence of its session (`evidence`, carried in the payload's own
/// `outcomeEvidence`), both settled into the same verdict. One the host refused
/// on either, or that is about a relationship DID the member has not proved it
/// controls, is left out: a policy weighs evidence, and none can count what the
/// host refused (`vtc/members/personhood/assert/0.3`, *Conformance*).
async fn policy_projection(
    state: &AppState,
    assertion: Assertion<'_>,
    presentation: &JsonValue,
    evidence: &[OutcomeEvidence],
    relationship_proofs: &[RelationshipProof],
) -> Projection {
    let Verified {
        presentation: verified,
        kept,
        mut findings,
    } = verified_presentation(
        assertion,
        presentation,
        relationship_proofs,
        &crate::credentials::vm_resolver::DidVmResolver::new(state.did_resolver.clone()),
        &crate::join::ops::present::credential_status_fetcher(state),
        SystemTime::now(),
    )
    .await;
    let mut vp_claims = extract_vp_claims(&verified);
    let trusted = crate::credentials::trusted_witnesses::live_for(state).await;
    let resolver = state.trust_task_vm_resolver();
    let ctx = crate::credentials::witness::WitnessContext {
        relationships_ks: &state.relationships_ks,
        trusted: &trusted,
        evidence,
        resolver: &resolver,
    };
    crate::credentials::witness::annotate_vp_claims(&ctx, &verified, &mut vp_claims).await;

    let projected = match vp_claims.get_mut("credentials") {
        Some(JsonValue::Array(credentials)) => std::mem::take(credentials),
        _ => Vec::new(),
    };
    // One projected entry for each credential kept, in order. Were they ever to
    // differ, no entry could be told from another, and none counts.
    let projected = if projected.len() == kept.len() {
        projected
    } else {
        error!("the personhood projection does not match the presentation; nothing counts");
        Vec::new()
    };
    let mut counted = Vec::with_capacity(projected.len());
    for (credential, (n, rests_on)) in projected.into_iter().zip(kept) {
        let finding = credential
            .get(crate::credentials::witness::WITNESS_BINDING_KEY)
            .and_then(|b| WitnessBinding::deserialize(b).ok())
            .as_ref()
            .and_then(Finding::of);
        if let Some(finding) = finding.filter(|f| !f.reaches_policy()) {
            findings.push((n, finding));
            continue;
        }
        // Last, and only for a session that a trusted witness completed: this
        // resolves a DID the member chose.
        if let Some(proof) = rests_on
            && !proof.verify(&resolver).await
        {
            findings.push((n, Finding::ProofNotVerified));
            warn!(
                member = %assertion.member,
                "the relationship proof for a witness credential did not verify; the credential \
                 is no personhood evidence"
            );
            continue;
        }
        findings.extend(finding.map(|f| (n, f)));
        counted.push(credential);
    }
    findings.sort_by_key(|(n, _)| *n);
    if let Some(vp) = vp_claims.as_object_mut() {
        vp.insert("credentials".into(), JsonValue::Array(counted));
    }
    Projection {
        vp_claims,
        findings,
    }
}

/// Eval the active `personhood.rego` with the assert-path
/// input shape:
///
/// ```json
/// { "applicant_did": "<did>", "vp_claims": <projection> }
/// ```
///
/// Fail-closed: any error path yields `false`.
/// Enforce one-membership-per-person, if this community's governance claims it.
///
/// A no-op when `personhood.singleMembership` is unset, which is every
/// community that has not published the claim. When it *is* set, uniqueness is
/// satisfied one of two ways:
///
/// - the assertion carries a pseudonym from a provider the community accepts,
///   and that pseudonym does not already belong to somebody else; or
/// - the evidence is the community's own `vetted/1` statement about this
///   member, and the community bound a pseudonym to the member when it issued
///   that statement (`vtc/endorsements/issue/0.1` with the
///   `org.openvtc.uniqueness` extension). The statement itself carries no
///   pseudonym — the binding is held server-side.
///
/// ## Why absence is a refusal
///
/// A community that publishes `singleMembership: true` is telling verifiers
/// its VMCs are PHCs. If an assertion with no pseudonym were allowed through,
/// that member would hold a credential asserting a property nobody checked —
/// and the community would have no way to know which of its members were
/// covered. Refusing is the only outcome that keeps the published claim true.
///
/// The error names the missing thing, because an operator hitting this has
/// almost certainly turned the flag on before arranging an IDVP, and
/// "personhood-policy-denied" would send them to the wrong file.
async fn enforce_single_membership(
    state: &AppState,
    member_did: &str,
    community_did: &str,
    vp_claims: &JsonValue,
) -> Result<(), AppError> {
    let governance = crate::community::load_profile(&state.community_ks)
        .await?
        .map(|p| p.personhood)
        .unwrap_or_default();
    if !governance.single_membership {
        return Ok(());
    }

    let pseudonyms = crate::members::pseudonym::extract(vp_claims, &governance.accepted_idvps);
    if pseudonyms.is_empty() {
        if presents_community_check(vp_claims, community_did, member_did)
            && crate::members::pseudonym::is_bound(&state.members_ks, member_did).await?
        {
            return Ok(());
        }
        return Err(AppError::Forbidden(
            "personhood-pseudonym-missing: this community enforces one membership per person, \
             so an assertion must carry a pseudonym from an accepted identity-verification \
             provider (see the community profile's personhood.acceptedIdvps), or present the \
             community's own vetted/1 statement issued with a uniqueness pseudonym \
             (ext.org.openvtc.uniqueness on vtc/endorsements/issue)"
                .into(),
        ));
    }

    // Every presented pseudonym is claimed, not just the first. A member may
    // legitimately present two accepted IDVCs; if either names a person
    // already here, they are that person — and then none is claimed.
    let pseudonyms: Vec<&str> = pseudonyms.iter().map(String::as_str).collect();
    // For a member who is still here under this DID, which none leaves meanwhile
    // (`crate::members::storage::move_member`).
    let _edit = crate::members::storage::edit_lock().await;
    if get_member(&state.members_ks, member_did).await?.is_none() {
        return Err(AppError::Conflict(
            "the member left, or moved to another DID, while this was in progress".into(),
        ));
    }
    crate::members::pseudonym::claim_all(&state.members_ks, community_did, &pseudonyms, member_did)
        .await
}

/// Whether `vp_claims` carries this community's own `vetted/1` statement about
/// `member_did`, for this community — the evidence shape the default policy's
/// identity-check rule reads, matched on the same four bindings. The claims are
/// [`policy_projection`]'s: the issuer named is the one whose key signed.
fn presents_community_check(vp_claims: &JsonValue, community_did: &str, member_did: &str) -> bool {
    let Some(credentials) = vp_claims.get("credentials").and_then(JsonValue::as_array) else {
        return false;
    };
    credentials.iter().any(|cred| {
        let issuer = cred.get("issuer").and_then(|i| {
            i.as_str()
                .or_else(|| i.get("id").and_then(JsonValue::as_str))
        });
        let subject = &cred["credentialSubject"];
        cred["type"]
            .as_array()
            .is_some_and(|t| t.iter().any(|v| v == "StatementCredential"))
            && subject["predicate"] == dtg_credentials::VETTED_V1
            && issuer == Some(community_did)
            && subject["id"] == member_did
            && subject["object"]["value"]["community"] == community_did
    })
}

/// Evaluate the active `personhood.rego` over the presented claims.
///
/// `community_did` is the DID the community signs its own credentials
/// with. It is passed in — rather than left for the policy to hardcode —
/// because the default policy's identity-check rule has to distinguish
/// "this community checked the applicant's identity" from "*somebody*
/// signed a `vetted/1` statement about them". Without the comparison, any
/// issuer in the world could mint the statement that unlocks personhood
/// here. The issuer it is compared with has signed: `vp_claims` holds verified
/// credentials only ([`policy_projection`]).
async fn evaluate_personhood_assert(
    state: &AppState,
    applicant_did: &str,
    community_did: &str,
    vp_claims: &JsonValue,
) -> Result<bool, AppError> {
    let Some(id) =
        get_active_policy_id(&state.active_policies_ks, PolicyPurpose::Personhood).await?
    else {
        warn!("no active personhood policy — assert rejected");
        return Ok(false);
    };
    let policy = get_policy(&state.policies_ks, id)
        .await?
        .ok_or_else(|| AppError::Internal(format!("active personhood policy {id} not found")))?;
    let compiled = compile_policy(&policy.rego_source, policy.id)?;
    let input = json!({
        "applicant_did": applicant_did,
        "community_did": community_did,
        "vp_claims": vp_claims,
    });
    let result = evaluate_policy(&compiled, "data.vtc.personhood.allow", input)?;
    Ok(result
        .pointer("/result/0/expressions/0/value")
        .and_then(|v| v.as_bool())
        .unwrap_or(false))
}

fn rfc3339(t: SystemTime) -> String {
    clock::secs(t)
}

// Suppress unused-import warning for `VerifiableCredential` —
// imported to allow Phase 5 expansion of the assert response
// to surface parsed VCs without a churn-y import change.
#[allow(dead_code)]
type _PhantomVc = (VerifiableCredential, Arc<()>);

#[cfg(test)]
mod single_membership_tests {
    use super::*;
    use crate::community::{CommunityProfile, PersonhoodGovernance, store_profile};
    use crate::test_support::TestVtc;

    const COMMUNITY: &str = "did:webvh:acme.example";
    const IDVP: &str = "did:webvh:idvp.example";
    const ALICE: &str = "did:key:zAlice";
    const BOB: &str = "did:key:zBob";

    /// A VTC whose governance carries `governance`.
    async fn vtc_with(governance: PersonhoodGovernance) -> TestVtc {
        let vtc = TestVtc::builder().build().await;
        let mut profile = CommunityProfile::new(COMMUNITY, "Acme");
        profile.personhood = governance;
        store_profile(&vtc.state.community_ks, &profile)
            .await
            .expect("seed profile");
        for did in [ALICE, BOB] {
            crate::members::store_member(
                &vtc.state.members_ks,
                &crate::members::Member::fresh(did),
            )
            .await
            .expect("seed member");
        }
        vtc
    }

    /// A pseudonym is not bound to a DID its member is just leaving.
    #[tokio::test]
    async fn no_pseudonym_is_bound_to_a_did_a_member_left_meanwhile() {
        let vtc = vtc_with(enforcing()).await;
        let members = &vtc.state.members_ks;
        let edit = crate::members::storage::edit_lock().await;
        let claims = claims_with_pseudonym(IDVP, "person-1");
        let asserting = enforce_single_membership(&vtc.state, ALICE, COMMUNITY, &claims);
        let leaving = async {
            // The assertion runs until it waits for the member's record.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            members.remove(format!("members:{ALICE}")).await.unwrap();
            drop(edit);
        };
        let (answer, ()) = tokio::join!(asserting, leaving);
        assert!(matches!(answer, Err(AppError::Conflict(_))), "{answer:?}");
        let held = crate::members::pseudonym::holder(members, COMMUNITY, "person-1").await;
        assert!(held.unwrap().is_none());
    }

    fn claims_with_pseudonym(issuer: &str, pseudonym: &str) -> JsonValue {
        json!({
            "holder": ALICE,
            "credentials": [{
                "issuer": issuer,
                "credentialSubject": { "id": ALICE, "pseudonym": pseudonym },
            }]
        })
    }

    fn enforcing() -> PersonhoodGovernance {
        PersonhoodGovernance {
            real_human: true,
            single_membership: true,
            accepted_idvps: vec![IDVP.into()],
            governance_framework_url: None,
        }
    }

    /// **The property that ties the two halves together.** A community that
    /// has not published the claim is not silently policed — every existing
    /// deployment keeps working exactly as before, with no pseudonym anywhere
    /// in sight.
    #[tokio::test]
    async fn a_community_that_claims_nothing_enforces_nothing() {
        let vtc = vtc_with(PersonhoodGovernance::default()).await;

        enforce_single_membership(
            &vtc.state,
            ALICE,
            COMMUNITY,
            &json!({ "holder": ALICE, "credentials": [] }),
        )
        .await
        .expect("no claim, no enforcement");
    }

    /// And the converse: publishing the claim turns the check on. The
    /// declaration *is* the switch, so a community cannot advertise PHC
    /// status to verifiers while quietly not checking it.
    #[tokio::test]
    async fn publishing_the_claim_turns_enforcement_on() {
        let vtc = vtc_with(enforcing()).await;

        let err = enforce_single_membership(
            &vtc.state,
            ALICE,
            COMMUNITY,
            &json!({ "holder": ALICE, "credentials": [] }),
        )
        .await
        .expect_err("an enforcing community must refuse evidence it cannot check");

        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert!(
            err.to_string().contains("personhood-pseudonym-missing"),
            "the operator needs to be sent to acceptedIdvps, not to the rego: {err}"
        );
    }

    /// The community's own `vetted/1` statement about `member`, as projected.
    fn claims_with_community_check(member: &str) -> JsonValue {
        json!({
            "holder": member,
            "credentials": [{
                "type": ["VerifiableCredential", "DTGCredential", "StatementCredential"],
                "issuer": COMMUNITY,
                "credentialSubject": {
                    "id": member,
                    "predicate": dtg_credentials::VETTED_V1,
                    "object": { "value": { "community": COMMUNITY, "method": "inPerson" } }
                }
            }]
        })
    }

    /// The community's own check satisfies `singleMembership` when — and only
    /// when — the community bound a pseudonym to the member at issue.
    #[tokio::test]
    async fn a_community_check_satisfies_uniqueness_only_with_a_binding() {
        let vtc = vtc_with(enforcing()).await;

        let err = enforce_single_membership(
            &vtc.state,
            ALICE,
            COMMUNITY,
            &claims_with_community_check(ALICE),
        )
        .await
        .expect_err("no binding, no uniqueness");
        assert!(
            err.to_string().contains("personhood-pseudonym-missing"),
            "{err}"
        );

        crate::members::pseudonym::claim_for_statement(
            &vtc.state.members_ks,
            COMMUNITY,
            "person-1",
            ALICE,
            uuid::Uuid::new_v4(),
        )
        .await
        .unwrap();
        enforce_single_membership(
            &vtc.state,
            ALICE,
            COMMUNITY,
            &claims_with_community_check(ALICE),
        )
        .await
        .expect("bound at issue");

        // The binding is Alice's: Bob presenting a check about himself has
        // none, and presenting Alice's check about Alice is not his evidence.
        for claims in [
            claims_with_community_check(BOB),
            claims_with_community_check(ALICE),
        ] {
            assert!(
                enforce_single_membership(&vtc.state, BOB, COMMUNITY, &claims)
                    .await
                    .is_err()
            );
        }
    }

    /// The happy path: an accepted provider's pseudonym is claimed.
    #[tokio::test]
    async fn an_accepted_pseudonym_is_claimed() {
        let vtc = vtc_with(enforcing()).await;

        enforce_single_membership(
            &vtc.state,
            ALICE,
            COMMUNITY,
            &claims_with_pseudonym(IDVP, "person-1"),
        )
        .await
        .expect("first assertion");

        let held = crate::members::pseudonym::holder(&vtc.state.members_ks, COMMUNITY, "person-1")
            .await
            .expect("read")
            .expect("claimed");
        assert_eq!(held.member_did, ALICE);
    }

    /// The whole point: the same person, a second DID, refused.
    #[tokio::test]
    async fn the_same_person_cannot_join_twice() {
        let vtc = vtc_with(enforcing()).await;
        let claims = claims_with_pseudonym(IDVP, "person-1");

        enforce_single_membership(&vtc.state, ALICE, COMMUNITY, &claims)
            .await
            .expect("first");

        let err = enforce_single_membership(&vtc.state, BOB, COMMUNITY, &claims)
            .await
            .expect_err("one membership per person");
        assert!(matches!(err, AppError::Conflict(_)), "{err:?}");
    }

    /// Asserting again as the same member is not a duplicate — a second
    /// challenge or a renewed credential is the same human.
    #[tokio::test]
    async fn the_same_member_may_assert_again() {
        let vtc = vtc_with(enforcing()).await;
        let claims = claims_with_pseudonym(IDVP, "person-1");

        enforce_single_membership(&vtc.state, ALICE, COMMUNITY, &claims)
            .await
            .expect("first");
        enforce_single_membership(&vtc.state, ALICE, COMMUNITY, &claims)
            .await
            .expect("re-asserting is not a second person");
    }

    /// A pseudonym from an issuer the community has not published is not
    /// evidence of anything. Without this, anyone could mint themselves an
    /// unclaimed pseudonym and uniqueness would be decorative.
    #[tokio::test]
    async fn an_unaccepted_issuer_cannot_establish_uniqueness() {
        let vtc = vtc_with(enforcing()).await;

        let err = enforce_single_membership(
            &vtc.state,
            ALICE,
            COMMUNITY,
            &claims_with_pseudonym("did:key:zStranger", "person-1"),
        )
        .await
        .expect_err("an unaccepted issuer proves nothing");
        assert!(
            err.to_string().contains("personhood-pseudonym-missing"),
            "an unaccepted pseudonym is absent, not present-and-rejected: {err}"
        );
    }
}

#[cfg(test)]
mod accepted_predicate_tests {
    use super::*;
    use crate::test_support::TestVtc;

    /// An assertion is held to the community's list of predicates by the rule
    /// a join is held to.
    #[tokio::test]
    async fn an_assertion_shows_only_registered_predicates() {
        let vtc = TestVtc::builder().build().await;
        crate::endorsement_types::seed_defaults(&vtc.state.endorsement_types_ks)
            .await
            .unwrap();
        let own = "https://community.example/predicates/resident/1";
        let vetted = dtg_credentials::VETTED_V1;
        let mut wrong = Vec::new();
        for (kind, subject, accepted) in [
            ("StatementCredential", json!({ "predicate": vetted }), true),
            ("StatementCredential", json!({ "predicate": own }), false),
            ("StatementCredential", json!({}), false),
            ("StatementCredential", json!([{ "predicate": own }]), false),
            ("Permit", json!({ "predicate": own }), false),
            ("Permit", json!({ "predicate": [vetted, own] }), false),
            ("Permit", json!({ "predicate": { "op": "gte" } }), false),
            ("Permit", json!({ "name": "Alice" }), true),
        ] {
            let vp = json!({ "verifiableCredential": [{
                "type": ["VerifiableCredential", kind], "credentialSubject": subject
            }] });
            let projected = extract_vp_claims(&vp);
            let got = reject_unaccepted_statements(&vtc.state, &projected).await;
            if got.is_ok() != accepted {
                wrong.push(format!("{kind} {subject}: {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

#[cfg(test)]
mod proof_set_tests {
    //! A presentation by a member who signs with two keys.

    use super::*;
    use crate::members::{Member, store_member};
    use crate::test_support::TestVtc;
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    use affinidi_secrets_resolver::secrets::Secret;
    use vta_sdk::keys::KeyType;

    /// The default policy asks for a witness statement, which these
    /// presentations do not carry. Its refusal therefore shows that the
    /// challenge and every proof were accepted.
    const POLICY_ASKED: &str = "personhood-policy-denied";

    struct Holder {
        did: String,
        keys: [Secret; 2],
    }

    /// A member whose DID lists an Ed25519 and an ML-DSA-65 key under
    /// `authentication`.
    fn holder() -> Holder {
        let bundle = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap();
        let entry = |kind: KeyType| bundle.secrets.iter().find(|e| e.key_type == kind).unwrap();
        let classical = vta_sdk::did_key::secret_from_entry(entry(KeyType::Ed25519)).unwrap();
        let pq = entry(KeyType::MlDsa65);
        let (_, seed) = multibase::decode(&pq.private_key_multibase).unwrap();
        let seed: [u8; 32] = seed.try_into().expect("a 32-byte seed");
        Holder {
            did: bundle.did.clone(),
            keys: [
                classical,
                Secret::generate_ml_dsa_65(Some(&pq.key_id), Some(&seed)),
            ],
        }
    }

    /// `holder`'s presentation over `nonce`; each proof states the challenge
    /// at its place in `challenges`.
    async fn presentation(
        holder: &Holder,
        nonce: &str,
        challenges: [&str; 2],
        purpose: &str,
    ) -> JsonValue {
        let mut vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder.did,
            "verifiableCredential": [],
            "nonce": nonce,
        });
        let mut proofs = Vec::new();
        for (key, challenge) in holder.keys.iter().zip(challenges) {
            let options = SignOptions::new()
                .with_proof_purpose(purpose)
                .with_created(SystemTime::now())
                .with_challenge(challenge);
            let set = DataIntegrityProof::sign_multi(&vp, &[key], options)
                .await
                .unwrap();
            proofs.extend(set);
        }
        vp["proof"] = serde_json::to_value(proofs).unwrap();
        vp
    }

    async fn refusal(vtc: &TestVtc, did: &str, vp: &JsonValue) -> String {
        match assert_inner(&vtc.state, did, vp, &[], &[]).await {
            Ok(_) => panic!("the default policy asks for a witness statement"),
            Err(TaskError::App(e) | TaskError::Declared { error: e, .. }) => e.to_string(),
            Err(_) => panic!("personhood asks for no step-up"),
        }
    }

    #[tokio::test]
    async fn a_presentation_with_two_proofs_is_verified_whole() {
        let vtc = TestVtc::builder()
            .with_audit(true)
            .with_signers(true)
            .with_did_resolver(true)
            .build()
            .await;
        crate::policy::default::install_defaults(
            &vtc.state.policies_ks,
            &vtc.state.active_policies_ks,
        )
        .await
        .unwrap();
        let holder = holder();
        let did = holder.did.as_str();
        store_member(&vtc.state.members_ks, &Member::fresh(did))
            .await
            .unwrap();
        let challenge = || async {
            let chal = PersonhoodChallenge {
                id: Uuid::new_v4(),
                member_did: did.to_string(),
                expires_at: SystemTime::now() + clock::seconds(CHALLENGE_TTL_SECS),
            };
            store_challenge(&vtc.state, &chal).await.unwrap();
            chal.id.to_string()
        };
        const AUTH: &str = "authentication";

        let c = challenge().await;
        let vp = presentation(&holder, &c, [&c, &c], AUTH).await;
        let got = refusal(&vtc, did, &vp).await;
        assert!(got.contains(POLICY_ASKED), "{got}");

        for i in 0..2 {
            // A proof of the same key over another presentation.
            let c = challenge().await;
            let other = Uuid::new_v4().to_string();
            let mut broken = presentation(&holder, &c, [&c, &c], AUTH).await;
            broken["proof"][i] =
                presentation(&holder, &other, [&c, &c], AUTH).await["proof"][i].clone();
            let got = refusal(&vtc, did, &broken).await;
            assert!(got.contains("personhood-proof-invalid"), "{i}: {got}");

            // A proof made for another purpose.
            let c = challenge().await;
            let mut purpose = presentation(&holder, &c, [&c, &c], AUTH).await;
            purpose["proof"][i] =
                presentation(&holder, &c, [&c, &c], "assertionMethod").await["proof"][i].clone();
            let got = refusal(&vtc, did, &purpose).await;
            assert!(got.contains("personhood-proof-invalid"), "{i}: {got}");

            // A proof that states another challenge, and one that states none.
            let c = challenge().await;
            let mut challenges = [c.as_str(); 2];
            challenges[i] = &other;
            let differs = presentation(&holder, &c, challenges, AUTH).await;
            let got = refusal(&vtc, did, &differs).await;
            assert!(got.contains("different challenges"), "{i}: {got}");
            let mut none = presentation(&holder, &c, [&c, &c], AUTH).await;
            none["proof"][i]
                .as_object_mut()
                .unwrap()
                .remove("challenge");
            let got = refusal(&vtc, did, &none).await;
            assert!(got.contains("proof.challenge missing"), "{i}: {got}");
        }

        let c = challenge().await;
        let mut empty = presentation(&holder, &c, [&c, &c], AUTH).await;
        empty["proof"] = json!([]);
        let got = refusal(&vtc, did, &empty).await;
        assert!(got.contains("proof.challenge missing"), "{got}");
    }
}

#[cfg(test)]
mod witness_binding_tests {
    //! The personhood `assert` path's policy step, end to end from the
    //! presented VP: projection, the host's witness binding verdict, and the
    //! shipped default policy (#1068).

    use super::*;
    use crate::credentials::witness::OutcomeEvidence;
    use crate::credentials::witness::fixtures::{self, Witnessed};
    use crate::relationships::Relationship;
    use crate::relationships::storage::store_relationship;
    use crate::test_support::{TestVtc, dtg_json};
    use dtg_credentials::{DTGCredential, IssuerScope};

    const COMMUNITY: &str = "did:webvh:acme.example";
    const ALICE: &str = "did:key:zAlice";
    const BOB: &str = "did:key:zBob";

    /// A VTC running the shipped default policies, holding the published
    /// Alice → Bob edge (signed, as publication stores it).
    async fn vtc_holding_an_edge() -> (TestVtc, DTGCredential) {
        let vtc = TestVtc::builder().build().await;
        crate::policy::default::install_defaults(
            &vtc.state.policies_ks,
            &vtc.state.active_policies_ks,
        )
        .await
        .expect("install defaults");

        let vrc = DTGCredential::new_vrc(
            ALICE.into(),
            IssuerScope::Pairwise,
            BOB.into(),
            SystemTime::now(),
            None,
        );
        let mut vrc_jsonld = dtg_json(&vrc);
        vrc_jsonld["proof"] = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": format!("{ALICE}#key-0"),
            "proofPurpose": "assertionMethod",
            "proofValue": "z3FXQjecWufY46yg5abdVZsXqLhxhueuSoZgNSARiKBk"
        });
        let rel = Relationship {
            id: Uuid::new_v4(),
            issuer_did: ALICE.into(),
            subject_did: BOB.into(),
            vrc_digest_multibase: crate::credentials::ingress::digest_multibase(&vrc_jsonld)
                .unwrap(),
            vrc_jsonld,
            created_at: SystemTime::now(),
            persona: None,
            lifecycle: Default::default(),
        };
        store_relationship(
            &vtc.state.relationships_ks,
            &vtc.state.relationships_by_did_ks,
            &rel,
        )
        .await
        .expect("store edge");
        (vtc, vrc)
    }

    /// The Alice → Bob edge, as the party presented it to the witness.
    fn edge() -> JsonValue {
        dtg_json(&DTGCredential::new_vrc(
            ALICE.into(),
            IssuerScope::Pairwise,
            BOB.into(),
            SystemTime::now(),
            None,
        ))
    }

    /// A witness's VWC — a `witnessed/1` statement about Alice issuing an
    /// edge — presented by Alice, its `object.digestMultibase` set to `digest`
    /// (removed for `None`) before the witness signed it, with the outcome
    /// evidence of its session.
    ///
    /// `new_witnessed_vsc` computes the digest from the edge credential it is
    /// handed, so a VWC naming some other digest — or none — is not something
    /// the constructor produces; editing it before the witness signs is how a
    /// careless or dishonest witness would issue one.
    async fn witnessed(digest: Option<String>) -> (JsonValue, Witnessed) {
        let w = fixtures::witnessed_with(&edge(), BOB, |vwc| {
            let object = vwc["credentialSubject"]["object"]
                .as_object_mut()
                .expect("object is an object");
            match digest {
                Some(d) => {
                    object.insert("digestMultibase".into(), JsonValue::String(d));
                }
                None => {
                    object.remove("digestMultibase");
                }
            }
        })
        .await;
        let vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": ALICE,
            "verifiableCredential": [w.vwc.clone()]
        });
        (vp, w)
    }

    /// The projection of `presentation` by `member`, without relationship proofs.
    async fn projected(
        vtc: &TestVtc,
        member: &str,
        presentation: &JsonValue,
        evidence: &[OutcomeEvidence],
    ) -> Projection {
        let assertion = Assertion {
            community: COMMUNITY,
            member,
            challenge: "",
        };
        policy_projection(&vtc.state, assertion, presentation, evidence, &[]).await
    }

    /// The state the policy reads on Alice's one witness, or why it reads none.
    async fn verdict(
        vtc: &TestVtc,
        presentation: &JsonValue,
        evidence: &[OutcomeEvidence],
    ) -> Result<String, Finding> {
        let read = projected(vtc, ALICE, presentation, evidence).await;
        match read.vp_claims["credentials"].get(0) {
            Some(c) => Ok(c["witness_binding"]["state"].as_str().unwrap().to_string()),
            None => Err(read.findings[0].1),
        }
    }

    async fn decide(vtc: &TestVtc, presentation: &JsonValue, evidence: &[OutcomeEvidence]) -> bool {
        let read = projected(vtc, ALICE, presentation, evidence).await;
        evaluate_personhood_assert(&vtc.state, ALICE, COMMUNITY, &read.vp_claims)
            .await
            .expect("evaluate")
    }

    /// A trusted witness whose `digestMultibase` recomputes to an edge this
    /// community holds, with its session's outcome evidence, is personhood
    /// evidence under the shipped default.
    #[tokio::test]
    async fn assert_accepts_a_trusted_witness_bound_to_a_held_edge() {
        let (vtc, vrc) = vtc_holding_an_edge().await;
        let (vp, w) = witnessed(Some(vrc.digest_multibase().unwrap())).await;
        fixtures::trust(&vtc.state, &[&w.witness.did]).await;
        assert_eq!(
            verdict(&vtc, &vp, std::slice::from_ref(&w.evidence)).await,
            Ok("bound".into())
        );
        assert!(decide(&vtc, &vp, &[w.evidence]).await);
    }

    /// The list is empty by default, and an empty list trusts no witness: the
    /// same VWC, with the same evidence, grants nothing.
    #[tokio::test]
    async fn assert_refuses_every_witness_by_default() {
        let (vtc, vrc) = vtc_holding_an_edge().await;
        let (vp, w) = witnessed(Some(vrc.digest_multibase().unwrap())).await;
        assert_eq!(
            verdict(&vtc, &vp, std::slice::from_ref(&w.evidence)).await,
            Err(Finding::UntrustedWitness)
        );
        assert!(!decide(&vtc, &vp, &[w.evidence]).await);
    }

    /// A witness the community has not listed counts for nothing, whoever else
    /// is listed.
    #[tokio::test]
    async fn assert_refuses_an_unlisted_witness() {
        let (vtc, vrc) = vtc_holding_an_edge().await;
        let (vp, w) = witnessed(Some(vrc.digest_multibase().unwrap())).await;
        fixtures::trust(&vtc.state, &["did:key:z6MkSomeOtherWitness"]).await;
        assert_eq!(
            verdict(&vtc, &vp, std::slice::from_ref(&w.evidence)).await,
            Err(Finding::UntrustedWitness)
        );
        assert!(!decide(&vtc, &vp, &[w.evidence]).await);
    }

    /// VTI-CMP-023: without the outcome evidence of the session it cites, a
    /// VWC is not evidence that the witnessing completed.
    #[tokio::test]
    async fn assert_refuses_a_trusted_witness_without_outcome_evidence() {
        let (vtc, vrc) = vtc_holding_an_edge().await;
        let (vp, w) = witnessed(Some(vrc.digest_multibase().unwrap())).await;
        fixtures::trust(&vtc.state, &[&w.witness.did]).await;
        assert_eq!(
            verdict(&vtc, &vp, &[]).await,
            Err(Finding::NoOutcomeEvidence)
        );
        assert!(!decide(&vtc, &vp, &[]).await);
    }

    /// Evidence that does not pair — here, a response signed by somebody
    /// other than the witness — is no evidence.
    #[tokio::test]
    async fn assert_refuses_evidence_that_does_not_pair() {
        let (vtc, vrc) = vtc_holding_an_edge().await;
        let (vp, w) = witnessed(Some(vrc.digest_multibase().unwrap())).await;
        fixtures::trust(&vtc.state, &[&w.witness.did]).await;
        let forger = fixtures::Party::new();
        let mut forged = fixtures::outcome(&forger, &w.session, &w.vwc).await;
        forged["issuer"] = json!(w.witness.did);
        let evidence = [OutcomeEvidence {
            session: w.session.clone(),
            outcome: forged,
        }];
        assert_eq!(
            verdict(&vtc, &vp, &evidence).await,
            Err(Finding::OutcomeInvalid)
        );
        assert!(!decide(&vtc, &vp, &evidence).await);
    }

    /// DTG Credentials Security Considerations 6: a witness whose digest does
    /// not bind to the referenced edge is not evidence of it — even a trusted
    /// witness whose session completed. Before #1068 the default admitted
    /// every one of these on the issuer alone.
    #[tokio::test]
    async fn assert_refuses_a_witness_whose_digest_does_not_bind() {
        let (vtc, vrc) = vtc_holding_an_edge().await;

        // A well-formed digest of an edge this community does not hold.
        let elsewhere = DTGCredential::new_vrc(
            "did:key:zCarol".into(),
            IssuerScope::Pairwise,
            "did:key:zDave".into(),
            SystemTime::now(),
            None,
        )
        .digest_multibase()
        .unwrap();
        // The right edge, digested proof-included — the framework digest, a
        // plausible string that is not the value DTG Credentials specifies.
        let mut signed = dtg_json(&vrc);
        signed["proof"] = json!({ "type": "DataIntegrityProof", "proofValue": "zSig" });
        let wrong_coverage = crate::credentials::ingress::digest_multibase(&signed).unwrap();

        for (why, digest, state) in [
            ("names an edge not held here", Some(elsewhere), "unresolved"),
            (
                "digest over the wrong coverage",
                Some(wrong_coverage),
                "unresolved",
            ),
            ("no digest at all", None, "absent"),
            (
                "not a multihash",
                Some("not-a-digest".to_string()),
                "malformed",
            ),
        ] {
            let (vp, w) = witnessed(digest).await;
            fixtures::trust(&vtc.state, &[&w.witness.did]).await;
            assert_eq!(
                verdict(&vtc, &vp, std::slice::from_ref(&w.evidence)).await,
                Ok(state.to_string()),
                "{why}"
            );
            assert!(
                !decide(&vtc, &vp, &[w.evidence]).await,
                "{why}: must not grant personhood"
            );
        }
    }

    /// A witness statement is held to the same checks as any credential: one
    /// that is not signed, and one presented by a member it is not about, never
    /// reach the policy.
    #[tokio::test]
    async fn assert_reads_a_witness_statement_only_when_it_verifies_for_the_member() {
        let (vtc, vrc) = vtc_holding_an_edge().await;
        let (vp, w) = witnessed(Some(vrc.digest_multibase().unwrap())).await;
        fixtures::trust(&vtc.state, &[&w.witness.did]).await;
        let evidence = [w.evidence];
        let mut unsigned = vp.clone();
        unsigned["verifiableCredential"][0]
            .as_object_mut()
            .unwrap()
            .remove("proof");
        // One left out before it does not cost a statement its verdict.
        let mut mixed = vp.clone();
        mixed["verifiableCredential"]
            .as_array_mut()
            .unwrap()
            .insert(0, unsigned["verifiableCredential"][0].clone());
        for (member, presented, counts) in [
            (ALICE, &vp, true),
            (ALICE, &mixed, true),
            (ALICE, &unsigned, false),
            (BOB, &vp, false),
        ] {
            let claims = projected(&vtc, member, presented, &evidence)
                .await
                .vp_claims;
            assert_eq!(
                claims["credentials"].as_array().unwrap().len(),
                usize::from(counts),
                "{member}"
            );
            assert_eq!(
                evaluate_personhood_assert(&vtc.state, member, COMMUNITY, &claims)
                    .await
                    .unwrap(),
                counts,
                "{member}"
            );
        }
    }

    /// The verdict in the policy input is the host's. A presenter who writes
    /// `witness_binding: bound` onto an unbound witness does not get it past
    /// the projection.
    #[tokio::test]
    async fn assert_ignores_a_presenter_supplied_verdict() {
        let (vtc, _) = vtc_holding_an_edge().await;
        let (mut vp, w) = witnessed(None).await;
        fixtures::trust(&vtc.state, &[&w.witness.did]).await;
        vp["verifiableCredential"][0]["witness_binding"] =
            json!({ "state": "bound", "relationship_id": Uuid::new_v4() });
        assert!(!decide(&vtc, &vp, &[w.evidence]).await);
    }
}

#[cfg(test)]
mod evidence_tests {
    //! What a presented credential must be before the policy reads it. Through
    //! [`assert_inner`] from the signed presentation, under the shipped policy
    //! unless a test installs its own.

    use super::*;
    use crate::community::{CommunityProfile, PersonhoodGovernance, store_profile};
    use crate::credentials::LocalSigner;
    use crate::recognition::{RecognitionError, StatusListFetcher};
    use crate::test_support::TestVtc;
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    use vti_rooms_dtg::test_support::{Party, sign_as};

    const LIST: &str = "https://vtc.example.com/v1/status-lists/revocation";

    struct Fixture {
        vtc: TestVtc,
        community: Party,
        member: Party,
    }

    async fn fixture() -> Fixture {
        let (community, member) = (Party::new(), Party::new());
        let vtc = TestVtc::builder()
            .vtc_did(&community.did)
            .with_audit(true)
            .with_did_resolver(true)
            .with_credential_signer(Arc::new(LocalSigner::new(
                community.did.clone(),
                community.secret.clone(),
            )))
            .build()
            .await;
        crate::policy::default::install_defaults(
            &vtc.state.policies_ks,
            &vtc.state.active_policies_ks,
        )
        .await
        .unwrap();
        status_list::ensure_initial(
            &vtc.state.status_lists_ks,
            affinidi_status_list::StatusPurpose::Revocation,
            LIST.into(),
        )
        .await
        .unwrap();
        crate::test_support::seed_acl(&vtc.state.acl_ks, &member.did, crate::acl::VtcRole::Member)
            .await;
        crate::members::store_member(
            &vtc.state.members_ks,
            &crate::members::Member::fresh(&member.did),
        )
        .await
        .unwrap();
        Fixture {
            vtc,
            community,
            member,
        }
    }

    impl Fixture {
        /// This community's own identity check of `subject`, not yet signed.
        fn check_of(&self, subject: &str) -> JsonValue {
            json!({
                "@context": [
                    "https://www.w3.org/ns/credentials/v2",
                    "https://registry.trustoverip.org/dtg/context/v1"
                ],
                "type": ["VerifiableCredential", "DTGCredential", "StatementCredential"],
                "issuer": self.community.did,
                "validFrom": "2026-01-01T00:00:00Z",
                "credentialSubject": {
                    "id": subject,
                    "predicate": dtg_credentials::VETTED_V1,
                    "object": { "value": { "community": self.community.did, "method": "inPerson" } }
                }
            })
        }

        /// The member asserts personhood on `credentials`: whether the
        /// community accepted it, which the member's row must agree with.
        async fn asserts(&self, credentials: &[JsonValue]) -> Result<(), String> {
            let state = &self.vtc.state;
            let did = &self.member.did;
            let vp = self.presents(credentials).await;
            let answer = assert_inner(state, did, &vp, &[], &[]).await;
            let marked = get_member(&state.members_ks, did)
                .await
                .unwrap()
                .unwrap()
                .personhood;
            assert_eq!(answer.is_ok(), marked, "{:?}", answer.err());
            answer.map(|_| ()).map_err(|e| format!("{e:?}"))
        }

        /// `credentials` presented by the member for a fresh challenge.
        async fn presents(&self, credentials: &[JsonValue]) -> JsonValue {
            let did = &self.member.did;
            let challenge = challenge_inner(&self.vtc.state, did)
                .await
                .unwrap()
                .challenge_id
                .to_string();
            let mut vp = json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": ["VerifiablePresentation"],
                "holder": did,
                "nonce": challenge,
                "verifiableCredential": credentials,
            });
            let proof = DataIntegrityProof::sign(
                &vp,
                &self.member.secret,
                SignOptions::new()
                    .with_proof_purpose("authentication")
                    .with_challenge(challenge),
            )
            .await
            .unwrap();
            vp["proof"] = serde_json::to_value(proof).unwrap();
            vp
        }

        async fn activate(&self, rego: &str) {
            let state = &self.vtc.state;
            let mut policy = crate::policy::new_policy(
                PolicyPurpose::Personhood,
                rego.into(),
                [0; 32],
                "did:key:zOperator".into(),
                9,
            );
            policy.id = Uuid::new_v4();
            crate::policy::store_policy(&state.policies_ks, &policy)
                .await
                .unwrap();
            crate::policy::set_active_policy_id(
                &state.active_policies_ks,
                PolicyPurpose::Personhood,
                policy.id,
            )
            .await
            .unwrap();
        }
    }

    /// The community's own identity check is evidence when the community
    /// signed it, it is in force, and it is about the member.
    #[tokio::test]
    async fn a_community_check_counts_only_when_it_verifies() {
        let fix = fixture().await;
        let check = fix.check_of(&fix.member.did);
        let stranger = Party::new();
        let with = |key: &str, value: JsonValue| {
            let mut c = check.clone();
            c[key] = value;
            c
        };
        let mut altered = sign_as(&fix.community, fix.check_of(&stranger.did)).await;
        altered["credentialSubject"]["id"] = json!(fix.member.did);
        let mut wrong = Vec::new();
        for (why, credential) in [
            ("no proof", check.clone()),
            (
                "signed by another key",
                sign_as(&stranger, check.clone()).await,
            ),
            ("changed after it was signed", altered),
            (
                "expired",
                sign_as(
                    &fix.community,
                    with("validUntil", json!("2026-01-02T00:00:00Z")),
                )
                .await,
            ),
            (
                "not yet valid",
                sign_as(
                    &fix.community,
                    with("validFrom", json!("2999-01-01T00:00:00Z")),
                )
                .await,
            ),
            (
                // Not fetched: the reader takes `https` only.
                "a status that cannot be read",
                sign_as(
                    &fix.community,
                    with(
                        "credentialStatus",
                        json!({
                            "type": "BitstringStatusListEntry",
                            "statusPurpose": "revocation",
                            "statusListIndex": "4",
                            "statusListCredential": "http://vtc.example.com/list"
                        }),
                    ),
                )
                .await,
            ),
            (
                "about another member",
                sign_as(&fix.community, fix.check_of(&stranger.did)).await,
            ),
        ] {
            if fix.asserts(&[credential]).await.is_ok() {
                wrong.push(why);
            }
        }
        assert!(wrong.is_empty(), "accepted: {wrong:?}");

        // A credential that does not count does not spoil one that does.
        let signed = sign_as(&fix.community, check.clone()).await;
        fix.asserts(&[check, signed])
            .await
            .expect("the community's own signed check of this member");
    }

    /// A status list that answers the same for every entry.
    struct Listed(bool);

    #[async_trait::async_trait]
    impl StatusListFetcher for Listed {
        async fn check_status_bit(
            &self,
            _url: &str,
            _index: usize,
            _expected_issuer: Option<&str>,
        ) -> Result<bool, RecognitionError> {
            Ok(self.0)
        }
    }

    /// The statement as `vtc/endorsements/issue` builds it is read through its
    /// revocation entry: it counts until the community revokes it.
    #[tokio::test]
    async fn an_issued_check_counts_until_it_is_revoked() {
        let fix = fixture().await;
        let signer = fix.vtc.state.credential_signer.clone().unwrap();
        let request = json!({
            "id": "urn:uuid:issue-request",
            "type": "https://trusttasks.org/spec/vtc/endorsements/issue/0.1",
            "issuer": "did:key:zAdmin",
            "recipient": fix.community.did,
            "issuedAt": "2026-10-01T09:30:00Z",
            "payload": {}
        });
        let statement = crate::credentials::dtg::issue_vetted_statement(
            &signer.issuer(),
            &fix.member.did,
            json!({
                "community": fix.community.did,
                "method": "inPerson",
                "documentClasses": ["nationalId"],
                "claimsVerified": ["name.legal"],
                "livenessConfirmed": true
            }),
            &request,
            "urn:uuid:vetted",
            &CredentialStatusRef::revocation(LIST, 4),
            std::time::Duration::from_secs(365 * 86_400),
        )
        .await
        .unwrap();
        let vp = json!({ "holder": fix.member.did, "verifiableCredential": [statement] });
        let resolver = crate::credentials::vm_resolver::DidVmResolver::new(None);
        for (revoked, counts) in [(false, true), (true, false)] {
            let read = verified_presentation(
                Assertion {
                    community: &fix.community.did,
                    member: &fix.member.did,
                    challenge: "",
                },
                &vp,
                &[],
                &resolver,
                &Listed(revoked),
                SystemTime::now(),
            )
            .await;
            let allowed = evaluate_personhood_assert(
                &fix.vtc.state,
                &fix.member.did,
                &fix.community.did,
                &extract_vp_claims(&read.presentation),
            )
            .await
            .unwrap();
            assert_eq!(allowed, counts, "revoked: {revoked}");
        }
    }

    /// A community's own policy is handed only credentials that verify.
    #[tokio::test]
    async fn a_custom_policy_reads_only_verified_credentials() {
        let fix = fixture().await;
        fix.activate(
            "package vtc.personhood\nimport rego.v1\ndefault allow := false\n\
             allow if count(input.vp_claims.credentials) > 0\n",
        )
        .await;
        let issuer = Party::new();
        let identity = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "IdentityCredential"],
            "issuer": { "id": issuer.did },
            "credentialSubject": { "id": fix.member.did, "level": "high" }
        });
        for credentials in [
            vec![],
            vec![json!("eyJhbGciOiJFZERTQSJ9.e30.c2ln")],
            vec![identity.clone()],
            vec![sign_as(&fix.member, identity.clone()).await],
        ] {
            assert!(fix.asserts(&credentials).await.is_err(), "{credentials:#?}");
        }
        fix.asserts(&[sign_as(&issuer, identity).await])
            .await
            .expect("an identity credential its issuer signed");
    }

    /// A pseudonym binds a member only from a credential the accepted provider
    /// signed.
    #[tokio::test]
    async fn a_pseudonym_is_read_only_from_a_verified_credential() {
        let fix = fixture().await;
        fix.activate("package vtc.personhood\nimport rego.v1\nallow := true\n")
            .await;
        let provider = Party::new();
        let mut profile = CommunityProfile::new(&fix.community.did, "Acme");
        profile.personhood = PersonhoodGovernance {
            real_human: true,
            single_membership: true,
            accepted_idvps: vec![provider.did.clone()],
            governance_framework_url: None,
        };
        store_profile(&fix.vtc.state.community_ks, &profile)
            .await
            .unwrap();
        let identity = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "IdentityCredential"],
            "issuer": provider.did,
            "credentialSubject": { "id": fix.member.did, "pseudonym": "person-1" }
        });
        let holder = || async {
            crate::members::pseudonym::holder(
                &fix.vtc.state.members_ks,
                &fix.community.did,
                "person-1",
            )
            .await
            .unwrap()
        };
        let refused = fix.asserts(std::slice::from_ref(&identity)).await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("personhood-pseudonym-missing")),
            "{refused:?}"
        );
        assert!(holder().await.is_none());
        fix.asserts(&[sign_as(&provider, identity).await])
            .await
            .expect("signed by the accepted provider");
        assert_eq!(holder().await.unwrap().member_did, fix.member.did);
    }

    /// A challenge is good for one assertion, however many arrive at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_challenge_is_spent_by_one_assertion() {
        let fix = fixture().await;
        let check = sign_as(&fix.community, fix.check_of(&fix.member.did)).await;
        let vp = fix.presents(&[check]).await;
        let answers = futures_util::future::join_all((0..16).map(|_| {
            let (state, did, vp) = (fix.vtc.state.clone(), fix.member.did.clone(), vp.clone());
            tokio::spawn(async move { assert_inner(&state, &did, &vp, &[], &[]).await.is_ok() })
        }))
        .await;
        let accepted = answers.into_iter().filter(|a| *a.as_ref().unwrap()).count();
        assert_eq!(accepted, 1);
    }

    /// An assertion past its limits is refused before a credential is looked
    /// at, and its challenge is still good for a smaller one.
    #[tokio::test]
    async fn an_oversized_assertion_is_refused_unread() {
        let fix = fixture().await;
        let check = sign_as(&fix.community, fix.check_of(&fix.member.did)).await;
        let mut witnessed = fix.check_of(&fix.member.did);
        witnessed["credentialSubject"]["predicate"] = json!(dtg_credentials::WITNESSED_V1);
        let mut large = check.clone();
        large["note"] = json!("a".repeat(crate::join::JOIN_REQUEST_VP_MAX_BYTES));
        for (credentials, names) in [
            (vec![check.clone(); 33], "33 credentials"),
            (vec![witnessed; 17], "17 witness statements"),
            (vec![large], "exceeds 262144 bytes"),
        ] {
            let mut vp = fix.presents(&credentials).await;
            // Not signed any more, which would be found out only later.
            vp["proof"]["proofValue"] = json!("z1");
            let refusal = assert_inner(&fix.vtc.state, &fix.member.did, &vp, &[], &[])
                .await
                .err()
                .map(|e| format!("{e:?}"))
                .unwrap_or_default();
            assert!(refusal.contains(names), "{names}: {refusal}");
            let challenge = vp["nonce"].as_str().unwrap().parse().unwrap();
            assert!(
                take_challenge(&fix.vtc.state, challenge, &fix.member.did)
                    .await
                    .unwrap()
                    .is_some(),
                "{names}: the challenge is not spent"
            );
        }
        fix.asserts(&vec![check; 32]).await.expect("at the limit");
    }

    /// The operator is told when the community cannot read its own status list,
    /// and not when it is another issuer's.
    #[tokio::test]
    async fn an_unreadable_status_list_of_our_own_is_named_in_the_log() {
        let fix = fixture().await;
        let own = format!("{}-own", LIST.replace("https", "http"));
        let other = Party::new();
        for (issuer, told) in [(&fix.community, true), (&other, false)] {
            let mut check = fix.check_of(&fix.member.did);
            check["issuer"] = json!(issuer.did);
            check["credentialStatus"] = json!({
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListIndex": "4",
                "statusListCredential": own,
            });
            let check = sign_as(issuer, check).await;
            let logged = crate::test_support::CapturedWarnings::start();
            fix.asserts(&[check]).await.unwrap_err();
            let text = logged.text();
            let line = text
                .lines()
                .find(|l| l.contains("this community's own status list could not be read"));
            assert_eq!(line.is_some_and(|l| l.contains(&own)), told, "{text}");
        }
    }

    /// Once its binding is released, a member needs a new one: a community that
    /// admits a person once does not take the check alone.
    #[tokio::test]
    async fn a_released_binding_no_longer_stands_for_a_member() {
        let fix = fixture().await;
        let mut profile = CommunityProfile::new(&fix.community.did, "Acme");
        profile.personhood = PersonhoodGovernance {
            real_human: true,
            single_membership: true,
            accepted_idvps: vec!["did:web:provider.example".into()],
            governance_framework_url: None,
        };
        let state = &fix.vtc.state;
        store_profile(&state.community_ks, &profile).await.unwrap();
        crate::members::pseudonym::claim(
            &state.members_ks,
            &fix.community.did,
            "person-1",
            &fix.member.did,
        )
        .await
        .unwrap();
        let check = sign_as(&fix.community, fix.check_of(&fix.member.did)).await;
        fix.asserts(std::slice::from_ref(&check))
            .await
            .expect("the check, and a binding");
        for binding in crate::members::pseudonym::bindings(&state.members_ks)
            .await
            .unwrap()
        {
            assert!(
                crate::members::pseudonym::release_binding(&state.members_ks, binding)
                    .await
                    .unwrap()
            );
        }
        let vp = fix.presents(&[check]).await;
        let refusal = assert_inner(state, &fix.member.did, &vp, &[], &[])
            .await
            .err()
            .map(|e| format!("{e:?}"))
            .unwrap_or_default();
        assert!(
            refusal.contains("personhood-pseudonym-missing"),
            "{refusal}"
        );
    }

    // ─── witness credentials about a relationship DID (assert/0.3) ───────

    mod relationship_dids {
        use super::*;
        use crate::credentials::ingress::digest_multibase;
        use crate::credentials::relationship_proof::relationship_proofs_from_payload;
        use crate::credentials::witness::fixtures::{self, Witnessed};
        use affinidi_secrets_resolver::secrets::Secret;

        /// A relationship credential that `relationship` issued and this
        /// community holds, with the credential of a witness it trusts.
        async fn witnessed(fix: &Fixture, relationship: &str) -> Witnessed {
            let edge = crate::test_support::dtg_json(&dtg_credentials::DTGCredential::new_vrc(
                relationship.into(),
                dtg_credentials::IssuerScope::Pairwise,
                "did:key:zCounterparty".into(),
                SystemTime::now(),
                None,
            ));
            let state = &fix.vtc.state;
            crate::relationships::storage::store_relationship(
                &state.relationships_ks,
                &state.relationships_by_did_ks,
                &crate::relationships::Relationship {
                    id: Uuid::new_v4(),
                    issuer_did: relationship.into(),
                    subject_did: "did:key:zCounterparty".into(),
                    vrc_digest_multibase: digest_multibase(&edge).unwrap(),
                    vrc_jsonld: edge.clone(),
                    created_at: SystemTime::now(),
                    persona: None,
                    lifecycle: Default::default(),
                },
            )
            .await
            .unwrap();
            let w = fixtures::witnessed(&edge, "did:key:zCounterparty").await;
            fixtures::trust(state, &[&w.witness.did]).await;
            w
        }

        /// An entry for `vwc` and the challenge `vp` answers, not yet signed.
        fn entry(fix: &Fixture, relationship: &str, vwc: &JsonValue, vp: &JsonValue) -> JsonValue {
            json!({
                "type": "personhoodRelationshipControl",
                "community": fix.community.did,
                "member": fix.member.did,
                "relationshipDid": relationship,
                "challenge": vp["proof"]["challenge"],
                "vwcDigestMultibase": digest_multibase(vwc).unwrap(),
            })
        }

        async fn proof(key: &Secret, purpose: &str, entry: &JsonValue) -> JsonValue {
            let options = SignOptions::new().with_proof_purpose(purpose);
            let proof = DataIntegrityProof::sign(entry, key, options).await.unwrap();
            serde_json::to_value(proof).unwrap()
        }

        /// `entry` signed with each of `keys`: one proof, or a set.
        async fn signed(keys: &[Secret], mut entry: JsonValue) -> JsonValue {
            let mut set = Vec::new();
            for key in keys {
                set.push(proof(key, "authentication", &entry).await);
            }
            entry["proof"] = match set.len() {
                1 => set.remove(0),
                _ => JsonValue::Array(set),
            };
            entry
        }

        /// The outcome of an assertion by `member`; the member's row must say
        /// the same.
        async fn outcome(
            fix: &Fixture,
            member: &str,
            vp: &JsonValue,
            evidence: &[OutcomeEvidence],
            entries: &[JsonValue],
        ) -> Result<(), (Option<&'static str>, String)> {
            let proofs = if entries.is_empty() {
                Vec::new()
            } else {
                relationship_proofs_from_payload(&json!({ "relationshipProofs": entries })).unwrap()
            };
            let answer = assert_inner(&fix.vtc.state, member, vp, evidence, &proofs).await;
            let marked = get_member(&fix.vtc.state.members_ks, member)
                .await
                .unwrap()
                .unwrap()
                .personhood;
            assert_eq!(answer.is_ok(), marked);
            answer.map(|_| ()).map_err(|e| (e.code(), format!("{e:?}")))
        }

        async fn another_member(fix: &Fixture) -> Party {
            let party = Party::new();
            let state = &fix.vtc.state;
            crate::test_support::seed_acl(&state.acl_ks, &party.did, crate::acl::VtcRole::Member)
                .await;
            let row = crate::members::Member::fresh(&party.did);
            crate::members::store_member(&state.members_ks, &row)
                .await
                .unwrap();
            party
        }

        /// The witness credential counts where the relationship DID signed for
        /// this member, this community and this challenge. No record is kept of
        /// that DID, so it counts for another member too, as the shipped policy
        /// says.
        #[tokio::test]
        async fn a_witness_about_a_relationship_did_counts_with_its_proof() {
            let mut fix = fixture().await;
            let relationship = Party::new();
            let w = witnessed(&fix, &relationship.did).await;
            for _ in 0..2 {
                let vp = fix.presents(std::slice::from_ref(&w.vwc)).await;
                let e = entry(&fix, &relationship.did, &w.vwc, &vp);
                let e = signed(std::slice::from_ref(&relationship.secret), e).await;
                let evidence = std::slice::from_ref(&w.evidence);
                let answer = outcome(&fix, &fix.member.did, &vp, evidence, &[e]).await;
                assert_eq!(answer, Ok(()));
                fix.member = another_member(&fix).await;
            }
        }

        /// Every way a relationship proof can fail leaves the witness credential
        /// out, and the refusal says which credential and why, and names nobody.
        #[tokio::test]
        async fn a_witness_about_a_relationship_did_counts_only_with_its_own_proof() {
            let fix = fixture().await;
            let (relationship, other) = (Party::new(), Party::new());
            let w = witnessed(&fix, &relationship.did).await;
            let elsewhere = witnessed(&fix, &other.did).await;
            let trusted = [w.witness.did.as_str(), elsewhere.witness.did.as_str()];
            fixtures::trust(&fix.vtc.state, &trusted).await;
            let another_use = "was made for another community, member, challenge or DID";
            let not_verified = "the relationship proof for it did not verify";
            let no_proof = "no relationship proof for it came with the assertion";
            let own = std::slice::from_ref(&relationship.secret);
            let digest = digest_multibase(&w.vwc).unwrap();
            for (case, expected) in [
                ("no entry", no_proof),
                ("another community", another_use),
                ("another member", another_use),
                ("another challenge", another_use),
                ("another relationship DID", another_use),
                ("another witness credential", no_proof),
                ("changed to this challenge", not_verified),
                ("signed by another DID", not_verified),
                ("signed by the member", not_verified),
                ("another purpose", not_verified),
                ("one proof of a set is not good", not_verified),
                ("one proof of a set is of an unknown suite", not_verified),
                ("one proof of a set is by another DID", not_verified),
            ] {
                let vp = fix.presents(std::slice::from_ref(&w.vwc)).await;
                let good = entry(&fix, &relationship.did, &w.vwc, &vp);
                let with = |member: &str, value: &str| {
                    let mut e = good.clone();
                    e[member] = json!(value);
                    e
                };
                let mut e = match case {
                    "another community" => signed(own, with("community", &other.did)).await,
                    "another member" => signed(own, with("member", &other.did)).await,
                    "another challenge" => signed(own, with("challenge", "another")).await,
                    "another relationship DID" => {
                        let theirs = std::slice::from_ref(&other.secret);
                        signed(theirs, with("relationshipDid", &other.did)).await
                    }
                    "another witness credential" => {
                        let theirs = digest_multibase(&elsewhere.vwc).unwrap();
                        signed(own, with("vwcDigestMultibase", &theirs)).await
                    }
                    "changed to this challenge" => signed(own, with("challenge", "older")).await,
                    "signed by another DID" => {
                        signed(std::slice::from_ref(&other.secret), good.clone()).await
                    }
                    "signed by the member" => {
                        signed(std::slice::from_ref(&fix.member.secret), good.clone()).await
                    }
                    _ => signed(own, good.clone()).await,
                };
                match case {
                    "changed to this challenge" => e["challenge"] = good["challenge"].clone(),
                    "another purpose" => {
                        e["proof"] = proof(&own[0], "assertionMethod", &good).await;
                    }
                    "one proof of a set is not good" => {
                        let bad = proof(&own[0], "authentication", &json!({})).await;
                        e["proof"] = json!([e["proof"], bad]);
                    }
                    "one proof of a set is of an unknown suite" => {
                        let mut unknown = e["proof"].clone();
                        unknown["cryptosuite"] = json!("some-suite-2099");
                        e["proof"] = json!([e["proof"], unknown]);
                    }
                    "one proof of a set is by another DID" => {
                        let theirs = proof(&other.secret, "authentication", &good).await;
                        e["proof"] = json!([e["proof"], theirs]);
                    }
                    _ => {}
                }
                let entries = if case == "no entry" { vec![] } else { vec![e] };
                let evidence = std::slice::from_ref(&w.evidence);
                let logged = crate::test_support::CapturedWarnings::start();
                let refusal = outcome(&fix, &fix.member.did, &vp, evidence, &entries).await;
                let logged = logged.text();
                let (code, text) = refusal.expect_err(case);
                assert_eq!(
                    code,
                    Some(ASSERT_ERR_PRESENTATION_INVALID),
                    "{case}: {text}"
                );
                assert!(
                    text.contains("credential 1 did not count: "),
                    "{case}: {text}"
                );
                assert!(text.contains(expected), "{case}: {text}");
                for private in [&relationship.did, &digest, &other.did] {
                    assert!(!text.contains(private), "{case}: told: {text}");
                    assert!(!logged.contains(private), "{case}: logged: {logged}");
                }
                assert!(!text.contains(&w.witness.did), "{case}: {text}");
            }
        }

        /// Stands in for the lookup of a `did:webvh`: it tells its log which DID
        /// it reads, at every level, from itself and from a task and a thread it
        /// starts, and finds the DID deactivated.
        struct Deactivated {
            /// Set while it looks; it goes on once the test has cleared it.
            looking: std::sync::Arc<std::sync::atomic::AtomicBool>,
            lookups: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }

        impl affinidi_did_resolver_cache_sdk::AsyncResolver for Deactivated {
            fn name(&self) -> &str {
                "deactivated"
            }

            fn resolve<'a>(
                &'a self,
                did: &'a affinidi_tdk::did_common::DID,
            ) -> std::pin::Pin<
                Box<dyn Future<Output = affinidi_did_resolver_cache_sdk::Resolution> + Send + 'a>,
            > {
                use std::sync::atomic::Ordering::SeqCst;
                Box::pin(async move {
                    self.lookups.fetch_add(1, SeqCst);
                    self.looking.store(true, SeqCst);
                    tracing::trace!("reading {did}");
                    tracing::debug!("reading {did}");
                    tracing::info!("reading {did}");
                    let named = did.to_string();
                    tokio::spawn(async move { tracing::warn!("a task reads {named}") })
                        .await
                        .unwrap();
                    let named = did.to_string();
                    tokio::task::spawn_blocking(move || tracing::warn!("a thread reads {named}"))
                        .await
                        .unwrap();
                    while self.looking.load(SeqCst) {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                    tracing::warn!("{did} is deactivated");
                    tracing::error!("{did} is deactivated");
                    Some(Err(
                        affinidi_did_resolver_cache_sdk::ResolverError::ResolutionFailed(format!(
                            "{did} is deactivated"
                        )),
                    ))
                })
            }
        }

        /// No line of the log, at any level, names the relationship DID or its
        /// host: whether it cannot be found, is deactivated, lists a key of a
        /// type this build does not know, or did not sign the entry, which makes
        /// the verifier read the document a second time, in a task of its own.
        /// The log is the whole process's, so a task or a thread started below
        /// counts too. A proof by another DID is refused without reading that
        /// DID's document. What others log meanwhile is not lost.
        ///
        /// The hosts are this test's own: a second reading is not made within
        /// seconds of another one of the same DID, by whichever test.
        #[tokio::test]
        async fn the_log_never_names_a_relationship_did() {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
            let log = crate::test_support::ProcessLog::start();
            let mut fix = fixture().await;
            let unread = "did:web:unlogged.invalid";
            let odd = "did:web:unlogged.example";
            let gone = "did:webvh:QmScid:unlogged.test";
            let key = |did: &str| {
                Secret::generate_ed25519(Some(&format!("{did}#key-0")), Some(&[0x44; 32]))
            };
            let document = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": odd,
                "verificationMethod": [
                    {
                        "id": format!("{odd}#key-0"),
                        "type": "Multikey",
                        "controller": odd,
                        "publicKeyMultibase": key(odd).get_public_keymultibase().unwrap(),
                    },
                    {
                        "id": format!("{odd}#key-1"),
                        "type": "JsonWebKey",
                        "controller": odd,
                        "publicKeyJwk": { "kty": "RSA", "n": "AQAB", "e": "AQAB" },
                    },
                ],
                "authentication": [format!("{odd}#key-0"), format!("{odd}#key-1")],
            });
            let looking = std::sync::Arc::new(AtomicBool::new(false));
            let lookups = std::sync::Arc::new(AtomicUsize::new(0));
            // One of its own: a resolver takes no other lookup once it is shared.
            let config = affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default();
            let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(config.build())
                .await
                .unwrap();
            resolver
                .add_did_document(odd, serde_json::from_value(document).unwrap())
                .await;
            resolver.set_resolver(
                affinidi_did_resolver_cache_sdk::MethodName::Webvh,
                Box::new(Deactivated {
                    looking: std::sync::Arc::clone(&looking),
                    lookups: std::sync::Arc::clone(&lookups),
                }),
            );

            fix.vtc.state.did_resolver = Some(resolver);

            // By itself each lookup names the DID it is about.
            let vm = fix.vtc.state.trust_task_vm_resolver();
            for (did, host) in [
                ("did:web:control.invalid", "control.invalid"),
                ("did:webvh:QmScid:control.test", "control.test"),
                (odd, "unlogged.example"),
            ] {
                log.clear();
                tokio::select! {
                    _ = vti_common::auth::PurposeVmResolver::published_key_types(
                        &vm,
                        did,
                        vti_common::auth::ProofPurpose::Authentication,
                    ) => {}
                    () = async {
                        loop {
                            looking.store(false, SeqCst);
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        }
                    } => {}
                }
                assert!(log.text().contains(host), "{did}: {}", log.text());
                if did.contains("webvh") {
                    assert!(log.text().contains("a task reads"));
                    assert!(log.text().contains("a thread reads"));
                }
            }

            let mut named: Vec<String> = Vec::new();
            for (case, did, signer, counts) in [
                ("not found", unread, unread, false),
                ("deactivated", gone, gone, false),
                ("a key of an unknown type", odd, odd, true),
                ("changed after signing", odd, odd, false),
                ("by another DID", odd, gone, false),
            ] {
                let w = witnessed(&fix, did).await;
                fix.member = another_member(&fix).await;
                let vp = fix.presents(std::slice::from_ref(&w.vwc)).await;
                let mut e = entry(&fix, did, &w.vwc, &vp);
                if case == "changed after signing" {
                    let challenge = std::mem::replace(&mut e["challenge"], json!("another"));
                    e = signed(&[key(signer)], e).await;
                    e["challenge"] = challenge;
                } else {
                    e = signed(&[key(signer)], e).await;
                }
                let evidence = std::slice::from_ref(&w.evidence);
                let before = lookups.load(SeqCst);
                let done = AtomicBool::new(false);
                log.clear();
                let (answer, beside) = tokio::join!(
                    async {
                        let entries = [e];
                        let answer = outcome(&fix, &fix.member.did, &vp, evidence, &entries).await;
                        done.store(true, SeqCst);
                        answer
                    },
                    async {
                        let mut beside = 0;
                        while !done.load(SeqCst) {
                            if looking.load(SeqCst) {
                                tracing::info!("logged beside a lookup");
                                beside += 1;
                                looking.store(false, SeqCst);
                            }
                            tokio::task::yield_now().await;
                        }
                        beside
                    }
                );
                let text = log.text();
                assert_eq!(answer.is_ok(), counts, "{case}: {answer:?}");
                assert!(text.contains(&fix.member.did), "{case}: {text}");
                named.extend(
                    text.lines()
                        .filter(|line| line.contains("unlogged."))
                        .map(|line| format!("{case}: {line}")),
                );
                assert_eq!(text.matches("logged beside a lookup").count(), beside);
                assert_eq!(beside > 0, case == "deactivated", "{case}");
                if case == "by another DID" {
                    assert_eq!(lookups.load(SeqCst), before);
                }
            }
            assert!(named.is_empty(), "{named:#?}");
        }

        /// The checks of a witness credential hold for one about a relationship
        /// DID as well, and whatever the policy accepts: it reads no credential
        /// the host refused.
        #[tokio::test]
        async fn no_policy_counts_a_witness_the_host_refused() {
            let fix = fixture().await;
            fix.activate(
                "package vtc.personhood\nimport rego.v1\ndefault allow := false\n\
                 allow if count(input.vp_claims.credentials) > 0\n",
            )
            .await;
            let relationship = Party::new();
            let own = std::slice::from_ref(&relationship.secret);
            let w = witnessed(&fix, &relationship.did).await;
            let mut altered = w.vwc.clone();
            altered["validFrom"] = json!("2020-01-01T00:00:00Z");
            let evidence = std::slice::from_ref(&w.evidence);
            for (vwc, evidence, trusted, with_proof, expected) in [
                (&w.vwc, &evidence[..0], true, true, "no outcome evidence"),
                (&w.vwc, evidence, false, true, "this community trusts"),
                (&altered, evidence, true, true, "its signature, its dates"),
                (&w.vwc, evidence, true, false, "no relationship proof"),
                (&w.vwc, evidence, true, true, ""),
            ] {
                let list: &[&str] = if trusted { &[&w.witness.did] } else { &[] };
                fixtures::trust(&fix.vtc.state, list).await;
                let vp = fix.presents(std::slice::from_ref(vwc)).await;
                let e = signed(own, entry(&fix, &relationship.did, vwc, &vp)).await;
                let entries = if with_proof { vec![e] } else { vec![] };
                let answer = outcome(&fix, &fix.member.did, &vp, evidence, &entries).await;
                if expected.is_empty() {
                    assert_eq!(answer, Ok(()));
                } else {
                    let text = answer.expect_err(expected).1;
                    assert!(text.contains(expected), "{expected}: {text}");
                }
            }
        }

        /// A relationship DID that publishes two algorithms for `authentication`
        /// signs with both, and only with keys it lists there.
        #[tokio::test]
        async fn a_relationship_did_signs_under_every_algorithm_it_publishes() {
            let fix = fixture().await;
            let did = "did:web:relationship.example";
            let id = |fragment: &str| format!("{did}#{fragment}");
            let ed = Secret::generate_ed25519(Some(&id("auth-0")), Some(&[0x41; 32]));
            let pq = Secret::generate_ml_dsa_65(Some(&id("auth-1")), Some(&[0x42; 32]));
            let other = Secret::generate_ed25519(Some(&id("attest-0")), Some(&[0x43; 32]));
            let vm = |key: &Secret| {
                json!({
                    "id": key.id,
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": key.get_public_keymultibase().unwrap(),
                })
            };
            let document = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [vm(&ed), vm(&pq), vm(&other)],
                "authentication": [ed.id, pq.id],
                "assertionMethod": [other.id],
            });
            let mut resolver = fix.vtc.state.did_resolver.clone().unwrap();
            resolver
                .add_did_document(did, serde_json::from_value(document).unwrap())
                .await;
            let w = witnessed(&fix, did).await;
            for (why, keys, counts) in [
                ("the classical proof alone", vec![ed.clone()], false),
                ("the post-quantum proof alone", vec![pq.clone()], false),
                (
                    "a key listed for assertions only",
                    vec![ed.clone(), pq.clone(), other],
                    false,
                ),
                ("both", vec![ed, pq], true),
            ] {
                let vp = fix.presents(std::slice::from_ref(&w.vwc)).await;
                let e = signed(&keys, entry(&fix, did, &w.vwc, &vp)).await;
                let evidence = std::slice::from_ref(&w.evidence);
                let answer = outcome(&fix, &fix.member.did, &vp, evidence, &[e]).await;
                assert_eq!(answer.is_ok(), counts, "{why}: {answer:?}");
            }
        }

        /// `payload` as a document of the assert task's `version` signed by the
        /// member, through the dispatcher: the answer's payload.
        async fn dispatched(fix: &Fixture, version: &str, payload: JsonValue) -> JsonValue {
            use crate::trust_tasks::{JoinAuthCtx, dispatch_trust_task_core};
            use vta_sdk::trust_task_sign::{HolderKey, build_unsigned, sign_in_place_with};
            let from = &fix.member;
            let uri =
                format!("https://trusttasks.org/spec/vtc/members/personhood/assert/{version}");
            let mut doc = build_unsigned(&uri, payload, &from.did, &fix.community.did).unwrap();
            let key = HolderKey::from_did_key(&from.did, &from.secret_multibase).unwrap();
            sign_in_place_with(&mut doc, &key).await.unwrap();
            let out = dispatch_trust_task_core(
                &fix.vtc.state,
                &JoinAuthCtx::didcomm(from.did.clone()),
                &serde_json::to_vec(&doc).unwrap(),
            )
            .await;
            let answer: JsonValue = serde_json::from_slice(&out.body).unwrap();
            answer["payload"].clone()
        }

        /// Whether any row of `name` holds `needle`, in its key or its value.
        async fn holds(fix: &Fixture, name: &str, needle: &str) -> bool {
            let has = |bytes: &[u8]| {
                bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes())
            };
            let rows = fix.vtc.store.keyspace(name).unwrap();
            let rows = rows.prefix_iter_raw(Vec::new()).await.unwrap();
            rows.iter().any(|(k, v)| has(k) || has(v))
        }

        /// From the received document to the store: 0.3 has the member, 0.2
        /// does not, and neither the statement nor the link it makes is in any
        /// row afterwards — accepted or refused.
        #[tokio::test]
        async fn neither_the_statement_nor_the_link_is_kept() {
            use crate::store::keyspaces as ks;
            let fix = fixture().await;
            let relationship = Party::new();
            let w = witnessed(&fix, &relationship.did).await;
            let mut private = vec![digest_multibase(&w.vwc).unwrap()];
            for (version, key, expected) in [
                ("0.2", &relationship.secret, "malformedRequest"),
                ("0.3", &fix.member.secret, ASSERT_ERR_PRESENTATION_INVALID),
                ("0.3", &relationship.secret, ""),
            ] {
                let vp = fix.presents(std::slice::from_ref(&w.vwc)).await;
                let e = entry(&fix, &relationship.did, &w.vwc, &vp);
                let e = signed(std::slice::from_ref(key), e).await;
                private.push(e["proof"]["proofValue"].as_str().unwrap().to_string());
                let payload = json!({
                    "did": fix.member.did,
                    "presentation": vp,
                    "outcomeEvidence": [{
                        "session": w.evidence.session,
                        "outcome": w.evidence.outcome,
                    }],
                    "relationshipProofs": [e],
                });
                let answer = dispatched(&fix, version, payload).await;
                let code = answer["code"].as_str().unwrap_or_default();
                assert_eq!(code, expected, "{version}: {answer}");
                assert!(!answer.to_string().contains(&relationship.did), "{answer}");
            }

            // The scan finds what is there: the member, and the relationship
            // credential the community was given.
            assert!(holds(&fix, ks::MEMBERS, &fix.member.did).await);
            assert!(holds(&fix, ks::RELATIONSHIPS, &relationship.did).await);
            for name in ks::ALL {
                for statement in &private {
                    assert!(!holds(&fix, name, statement).await, "{name}");
                }
                let graph = [ks::RELATIONSHIPS, ks::RELATIONSHIPS_BY_DID].contains(name);
                let link = if graph {
                    &fix.member.did
                } else {
                    &relationship.did
                };
                assert!(!holds(&fix, name, link).await, "{name}");
            }
        }

        /// A challenge opened for another member is unknown to this one, and is
        /// still good for the member it was opened for. A spent one is unknown
        /// to everybody.
        #[tokio::test]
        async fn a_challenge_answers_only_for_the_member_it_was_opened_for() {
            let fix = fixture().await;
            let check = sign_as(&fix.community, fix.check_of(&fix.member.did)).await;
            let theirs = fix.presents(std::slice::from_ref(&check)).await;
            let challenge = theirs["nonce"].as_str().unwrap();
            let other = another_member(&fix).await;
            let mut vp = json!({
                "type": ["VerifiablePresentation"],
                "holder": other.did,
                "nonce": challenge,
                "verifiableCredential": [],
            });
            let options = SignOptions::new()
                .with_proof_purpose("authentication")
                .with_challenge(challenge.to_string());
            let proof = DataIntegrityProof::sign(&vp, &other.secret, options)
                .await
                .unwrap();
            vp["proof"] = serde_json::to_value(proof).unwrap();
            let unknown = outcome(&fix, &other.did, &vp, &[], &[]).await.unwrap_err();
            assert_eq!(unknown.0, Some(ASSERT_ERR_CHALLENGE_EXPIRED));

            let owner = &fix.member.did;
            assert_eq!(outcome(&fix, owner, &theirs, &[], &[]).await, Ok(()));
            let spent = assert_inner(&fix.vtc.state, owner, &theirs, &[], &[]).await;
            let spent = spent.err().unwrap();
            assert_eq!(spent.code(), Some(ASSERT_ERR_CHALLENGE_EXPIRED));
            assert_eq!(format!("{spent:?}"), unknown.1, "answered alike");
        }
    }
}
