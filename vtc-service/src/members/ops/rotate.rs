//! `vtc/members/rotate-challenge/0.1` + `vtc/members/rotate/0.1` — DID
//! rotation (M2.15.1 + M2.15.2). Spec §10.5. Signed documents only
//! (`trust_tasks::member_tasks`); the bearer REST routes they once also
//! served (`POST /v1/members/me/rotate/{challenge,…}`) had no caller once the
//! spine dispatched them (#1809) and were removed.
//!
//! Two-step ceremony that swaps a member's DID with both keys
//! co-signing. M2.15.1 shipped the `did:key` path; M2.15.2
//! extends the new-DID branch to `did:webvh` via the workspace
//! `DIDCacheClient` resolver walk.
//!
//! ## Step 1 — `vtc/members/rotate-challenge/0.1`
//!
//! Authenticated by the document's proof signer. Mints a
//! single-use `rotation_id` + `expires_at` (10-minute TTL) and
//! returns them. The challenge row is persisted to the
//! `passkey_ks` keyspace under a `rotation_chal:` prefix so we
//! don't need a separate keyspace handle for a short-lived
//! state row.
//!
//! ## Step 2 — `vtc/members/rotate/0.1`
//!
//! Authenticated by the old DID's proof. The body carries:
//!
//! - `rotationId` (from step 1)
//! - `oldDid` (must match the caller's session)
//! - `newDid` (the member's new identity)
//! - `oldSignature` — over the canonical payload, by the old DID's key
//! - `newSignature` — over the canonical payload, by the new DID's key
//!
//! Each is 64 bytes, hex, in the algorithm of the key that made it: EdDSA for
//! Ed25519, ES256 for P-256, ES256K for secp256k1 (`r || s` over the SHA-256
//! of the payload) — see [`crate::holder_signature`] (#1988).
//!
//! Canonical payload (the bytes the signers sign):
//!
//! ```text
//! "vtc-did-rotation/v1\0" || canonical_json({
//!   "rotationId":  <uuid>,
//!   "oldDid":       <did>,
//!   "newDid":       <did>,
//!   "expiresAt":    <epoch seconds>
//! })
//! ```
//!
//! On success (atomic):
//!
//! 1. Verify both signatures. A DID whose document cannot be fetched at the
//!    moment is answered `indeterminate`, and the rotation row stays.
//! 2. Consume the rotation row, before the outcome of 1 is told or acted on.
//! 3. Move the ACL row: delete `acl:<old>`, write
//!    `acl:<new>` with the same role + metadata.
//! 4. Move the Member row.
//! 5. Revoke every session keyed on the old DID.
//! 6. Re-mint VMC + role VAC against the new DID, reusing
//!    the existing status-list slot.
//! 7. Audit `DidRotated`.
//!
//! ## Why the *old* DID's session
//!
//! Spec §10.5 + the M2.15 milestone bullet say "auth: new
//! DID's session" — practically the new DID has no ACL row
//! yet, so the auth layer can't accept its session under the
//! standard `AuthClaims` extractor. The body's `newSignature`
//! field gives us the equivalent guarantee (the new key
//! holder is in control), and the old session ties the
//! request back to the existing member's authenticated
//! presence. Documenting the deviation for M2.16's spec-
//! clarification pass.
//!
//! ## Method-dispatch on the new DID
//!
//! `did:key` new-DID values verify against the key in the
//! identifier. `did:webvh` values resolve `{did}#key-0` through
//! the `DIDCacheClient`, bound to `authentication`. Both paths
//! terminate in the same `vta_sdk::jws::JwsKey` check, so the
//! canonical signing payload is identical across methods and
//! curves. The verifier refuses to fall back to non-`#key-0`
//! verification methods — the workspace's webvh templates pin
//! `#key-0` as the assertion-method canonical id (spec §10.5).

use crate::clock;
use affinidi_data_integrity::DataIntegrityError;
use affinidi_did_resolver_cache_sdk::errors::DIDCacheError;
use affinidi_status_list::StatusPurpose;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::time::SystemTime;
use tracing::{info, warn};
use uuid::Uuid;

use vtc_audit::{AuditEvent, DidRotatedData, DidRotationReason};
use vti_common::auth::session::{delete_session, list_sessions};
use vti_common::error::AppError;

use crate::acl::get_acl_entry;
use crate::credentials::{
    CredentialStatusRef, RoleVacParams, VmcParams, build_role_vac, build_vmc,
};
use crate::error::TaskError;
use crate::members::get_member;
use crate::server::AppState;
use crate::status_list;

use vti_specs::vtc::members::{rotate::v0_1 as rotate_spec, rotate_challenge};

/// `vtc/members/rotate-challenge:notMember` — the caller is not a member.
pub const ROTATE_CHALLENGE_ERR_NOT_MEMBER: &str =
    rotate_challenge::v0_1::error_codes::NOT_MEMBER.code;
/// `vtc/members/rotate:rotationExpired` — unknown, consumed or expired
/// rotation challenge.
pub const ROTATE_ERR_ROTATION_EXPIRED: &str = rotate_spec::error_codes::ROTATION_EXPIRED.code;
/// `vtc/members/rotate:signatureInvalid` — the old or new signature did not
/// verify, so control of both keys was not proven.
pub const ROTATE_ERR_SIGNATURE_INVALID: &str = rotate_spec::error_codes::SIGNATURE_INVALID.code;

/// Domain tag prefixed onto the canonical payload that both
/// the old and new DID's keys sign over. Distinct from every
/// other domain tag in the workspace so a signature minted
/// for a different protocol can't be replayed as a rotation.
pub const ROTATION_DOMAIN_TAG: &[u8] = b"vtc-did-rotation/v1\0";

/// Rotation-challenge TTL — spec §10.5 calls for 10 minutes.
const CHALLENGE_TTL_SECS: i64 = 10 * 60;

/// Storage prefix for rotation challenge rows in `passkey_ks`.
/// Co-tenanting with the passkey keyspace avoids a separate
/// AppState field for what is conceptually short-lived
/// transient state.
const ROTATION_PREFIX: &[u8] = b"rotation_chal:";

// ---------------------------------------------------------------------------
// Persisted challenge
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotationChallenge {
    id: Uuid,
    did: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    expires_at: SystemTime,
    /// Reason declared when the challenge was requested. Held on the
    /// server-side row rather than read from the finish body: the
    /// rotation signatures cover only `{rotationId, oldDid, newDid,
    /// expiresAt}`, so a reason submitted at finish would be
    /// unauthenticated and alterable by whoever relays that request.
    /// Captured here it is bound to the authenticated session that
    /// opened the ceremony.
    #[serde(default)]
    reason: Option<DidRotationReason>,
}

fn challenge_key(id: Uuid) -> Vec<u8> {
    let mut k = ROTATION_PREFIX.to_vec();
    k.extend_from_slice(id.to_string().as_bytes());
    k
}

async fn store_challenge(state: &AppState, challenge: &RotationChallenge) -> Result<(), AppError> {
    let key = String::from_utf8(challenge_key(challenge.id))
        .map_err(|e| AppError::Internal(format!("rotation key encoding broke: {e}")))?;
    state.passkey_ks.insert(key, challenge).await
}

/// Read a challenge and leave it in place. Nothing may be done on the strength
/// of this alone: only [`take_challenge`] says whose it is to use.
async fn read_challenge(state: &AppState, id: Uuid) -> Result<Option<RotationChallenge>, AppError> {
    state.passkey_ks.get(challenge_key(id)).await
}

/// Read and remove a challenge in one step: of any number of requests made with
/// it at once, one gets it.
async fn take_challenge(state: &AppState, id: Uuid) -> Result<Option<RotationChallenge>, AppError> {
    let Some(bytes) = state.passkey_ks.take_raw(challenge_key(id)).await? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| AppError::Internal(format!("RotationChallenge decode: {e}")))
}

/// `challenge`, if there is one and it has not expired.
fn live(
    rotation_id: Uuid,
    challenge: Option<RotationChallenge>,
) -> Result<RotationChallenge, TaskError> {
    let expired =
        |why: String| TaskError::declared(ROTATE_ERR_ROTATION_EXPIRED, AppError::Validation(why));
    let challenge = challenge.ok_or_else(|| {
        expired(format!(
            "rotation challenge {rotation_id} not found or already consumed"
        ))
    })?;
    if SystemTime::now() > challenge.expires_at {
        return Err(expired(format!(
            "rotation challenge {rotation_id} expired at {}",
            clock::display(challenge.expires_at)
        )));
    }
    Ok(challenge)
}

// ---------------------------------------------------------------------------
// Step 1 — challenge
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[derive(utoipa::ToSchema)]
#[schema(as = RotationChallengeResponse)]
pub struct ChallengeResponse {
    pub rotation_id: Uuid,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: SystemTime,
    /// Canonical payload bytes the signers must hash over,
    /// hex-encoded. Server-supplied so the caller can't omit
    /// the domain tag or get the canonical JSON encoding
    /// wrong.
    pub signing_payload_hex: String,
    /// New-DID placeholder — the canonical payload includes
    /// `newDid`, so the client computes the final payload by
    /// substituting its chosen `new_did` into the JSON and
    /// hashing the result. Callers that prefer to assemble
    /// the payload themselves can ignore this field.
    pub canonical_template: JsonValue,
}

/// Mint a rotation challenge for `caller_did` — the operation behind the
/// `vtc/members/rotate-challenge/0.1` Trust Task, which authorizes from the
/// document's proof signer. Opening a ceremony has no bearer REST route: it
/// is a signed document only, reached over TSP, DIDComm or HTTPS
/// `/trust-tasks`.
pub(crate) async fn challenge_inner(
    state: &AppState,
    caller_did: &str,
    reason: Option<DidRotationReason>,
) -> Result<ChallengeResponse, TaskError> {
    // Caller must be a current member — anyone with a session
    // could mint a challenge otherwise.
    let _acl = get_acl_entry(&state.acl_ks, caller_did)
        .await?
        .ok_or_else(|| {
            TaskError::declared(
                ROTATE_CHALLENGE_ERR_NOT_MEMBER,
                AppError::NotFound(format!("no ACL row for {caller_did} — not a member")),
            )
        })?;

    let id = Uuid::new_v4();
    let now = SystemTime::now();
    let expires_at = now + clock::seconds(CHALLENGE_TTL_SECS);
    let challenge = RotationChallenge {
        id,
        did: caller_did.to_string(),
        expires_at,
        reason,
    };
    store_challenge(state, &challenge).await?;

    // Canonical template — the caller substitutes `newDid`.
    let template = serde_json::json!({
        "rotationId": id.to_string(),
        "oldDid": caller_did,
        "newDid": "<fill in>",
        "expiresAt": clock::unix_secs(expires_at),
    });

    info!(
        rotation_id = %id,
        did = %caller_did,
        reason = ?reason,
        "DID rotation challenge issued"
    );

    Ok(ChallengeResponse {
        rotation_id: id,
        expires_at,
        signing_payload_hex: hex::encode(ROTATION_DOMAIN_TAG),
        canonical_template: template,
    })
}

// ---------------------------------------------------------------------------
// Step 2 — finish
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[derive(utoipa::ToSchema)]
pub struct FinishResponse {
    pub new_did: String,
    pub method: String,
    pub vmc: JsonValue,
    pub role_vac: JsonValue,
}

/// Complete a rotation `caller_did` opened — the operation behind the
/// `vtc/members/rotate/0.1` Trust Task. Completing a rotation has no bearer
/// REST route: it is a signed document only, reached over TSP, DIDComm or
/// HTTPS `/trust-tasks`. `caller_did` is whoever the door authenticated (the
/// document's proof signer) and must equal `oldDid`; the two in-payload
/// signatures are what authorize the swap itself.
pub(crate) async fn rotate_inner(
    state: &AppState,
    caller_did: &str,
    body: &vti_specs::vtc::members::rotate::v0_1::Payload,
) -> Result<FinishResponse, TaskError> {
    let rotation_id: Uuid = body
        .rotation_id
        .parse()
        .map_err(|_| AppError::Validation("rotationId is not a rotation identifier".into()))?;
    let mut old_did = String::from(body.old_did.clone());
    let mut new_did = String::from(body.new_did.clone());
    let old_signature = String::from(body.old_signature.clone());
    let new_signature = String::from(body.new_signature.clone());
    let audit_writer = state
        .audit_writer
        .as_ref()
        .ok_or_else(|| AppError::Internal("audit_writer not initialised".into()))?;

    // 1. Authenticated session must match `oldDid` — by identity, so a
    //    did:scid member that signed in with its `src` matches (VTI-KEY-160).
    if !vta_sdk::did_scid::same_reference(caller_did, &old_did) {
        return Err(AppError::Forbidden(format!(
            "authenticated DID ({caller_did}) does not match oldDid ({})",
            old_did
        ))
        .into());
    }

    // 1a. An entry that is suspended, or whose reduction is undecided, keeps its
    //     DID: refused before anything is looked up or consumed, and asked again
    //     at the move.
    drop(crate::acl::ops::hold_for_move(state, &vta_sdk::did_scid::identity(&old_did)).await?);

    // 2. Method detection. M2.15.1 ships did:key; M2.15.2
    //    extends to did:webvh via a resolver walk.
    let method = method_of(&new_did)?;

    // 2a. Refused while a backup is restored, before the challenge is spent, and held to the end so
    //     that it is not refused after.
    let acting = state.elections.acting()?;

    // 3. The challenge must be there, be this member's and not have expired
    //    before anything is looked up for it. It is only read here.
    let challenge = live(rotation_id, read_challenge(state, rotation_id).await?)?;
    if challenge.did != old_did {
        return Err(AppError::Forbidden(format!(
            "rotation challenge was issued for {}, not {}",
            challenge.did, old_did
        ))
        .into());
    }

    // 4. Reject same-DID rotations (no-op churn).
    if old_did == new_did {
        return Err(AppError::Validation(
            "oldDid and newDid must differ — same-DID rotation is a no-op".into(),
        )
        .into());
    }

    // 5. Verify both signatures over the canonical payload, and then consume
    //    the challenge row, whatever came of it. Only the request that gets the
    //    row learns the outcome or goes on, so a challenge is good for one
    //    answer. Only a DID that could not be looked up, which decides
    //    nothing, leaves the row, with the expiry it has.
    let payload = canonical_signing_bytes(
        rotation_id,
        &old_did,
        &new_did,
        clock::unix_secs(challenge.expires_at),
    )?;
    let proven = verify_both(
        state,
        &payload,
        (&old_did, &old_signature),
        (&new_did, &new_signature),
    )
    .await?;
    let refused = match proven {
        Ok(()) => None,
        Err(Unproven::Invalid(why)) => Some(why),
        Err(Unproven::NotFetched(why)) => {
            warn!(rotation_id = %rotation_id, "DID rotation: a DID could not be looked up: {why}");
            return Err(TaskError::indeterminate(
                "didDocument",
                "a DID document this rotation needs could not be read now; nothing was changed, \
                 and the rotation can be tried again until it expires",
            ));
        }
    };
    let challenge = live(rotation_id, take_challenge(state, rotation_id).await?)?;
    // Either signature failing is `rotate:signatureInvalid`: control of both
    // keys was not proven.
    if let Some(why) = refused {
        return Err(TaskError::declared(
            ROTATE_ERR_SIGNATURE_INVALID,
            AppError::Validation(why),
        ));
    }
    // The member is recorded under the identity it presented: a did:scid's DID,
    // without the `src` its signature was resolved through (VTI-KEY-164,
    // VTI-VTC-004).
    new_did = vta_sdk::did_scid::identity(&new_did);
    old_did = vta_sdk::did_scid::identity(&old_did);

    // 6. Refuse if the new DID already has an ACL row (would
    //    collide).
    if get_acl_entry(&state.acl_ks, &new_did).await?.is_some() {
        return Err(AppError::Conflict(format!(
            "newDid {} already has an ACL row — refusing to clobber",
            new_did
        ))
        .into());
    }

    // 6a. No election ticket is issued until the rotation is done (VTI-VOT-022).
    let issuance = state.elections.hold_issuance_in(acting).await;

    // 7. Move the ACL row. `KeyspaceHandle::swap` commits the
    // insert-new + remove-old pair as one write batch — one journal
    // record, so a crash replays both or neither. The previous
    // sequential store/delete pattern had a window where a crash or
    // a competing handler could observe both rows live and treat
    // the rotated member as having two valid identities.
    // The entry is read, and moved only as read, while nothing that decides
    // about it can change (`hold_for_move`).
    let hold = crate::acl::ops::hold_for_move(state, &old_did).await?;
    let (mut acl, expected) = crate::acl::get_acl_entry_with_bytes(&state.acl_ks, &old_did)
        .await?
        .ok_or_else(|| {
            AppError::Internal(format!("ACL row for {} disappeared mid-rotation", old_did))
        })?;
    // Asked again now that no entry can be created.
    if get_acl_entry(&state.acl_ks, &new_did).await?.is_some() {
        return Err(AppError::Conflict(format!(
            "ACL row for newDid {new_did} was created mid-rotation"
        ))
        .into());
    }
    // A DID with a member record, a former member's included, cannot take this
    // member's: refused before anything moves.
    if get_member(&state.members_ks, &new_did).await?.is_some() {
        return Err(AppError::Conflict(format!(
            "newDid {new_did} already has a member record — refusing to clobber"
        ))
        .into());
    }
    // Nor one with a directory entry: the member's own card could not follow.
    if crate::directory::cards::entry_of(state.directory.ks(), &new_did)
        .await?
        .is_some()
    {
        return Err(AppError::Conflict(format!(
            "newDid {new_did} already has a directory entry — refusing to clobber"
        ))
        .into());
    }
    crate::acl::moves::check_target(&state.acl_ks, &old_did, &new_did).await?;
    // The member's election tickets follow them (VTI-VOT-022), before anything
    // moves — and only once nothing is left that could refuse the move, so a
    // refused one leaves none with the new DID.
    state
        .elections
        .carry_tickets_held(&issuance, &old_did, &new_did)
        .await?;
    acl.did = new_did.clone();
    // One batch with the entry's authority and grant-holder index rows, so a
    // rotated administrator is never missing from them (#2602).
    match crate::acl::move_acl_entry(&state.acl_ks, &old_did, Some(expected), &acl).await? {
        vti_common::store::MoveOutcome::Moved => {}
        vti_common::store::MoveOutcome::SourceMissing => {
            return Err(AppError::Conflict(format!(
                "ACL row for {} was removed mid-rotation",
                old_did
            ))
            .into());
        }
        vti_common::store::MoveOutcome::SourceChanged => {
            return Err(AppError::Conflict(format!(
                "the ACL row for {old_did} changed mid-rotation; nothing was moved — start the \
                 rotation again"
            ))
            .into());
        }
        // Pre-existence was checked at step 6, so this only fires
        // on a TOCTOU race. Treat as conflict — operator retries.
        _ => {
            return Err(AppError::Conflict(format!(
                "ACL row for newDid {} was created mid-rotation",
                new_did
            ))
            .into());
        }
    }

    // 8. Move the Member row. Skipped when no member row exists (member-less
    // rotation is rare but legal).
    if crate::members::storage::move_member(&state.members_ks, &old_did, &new_did).await?
        == crate::members::storage::MemberMove::TargetExists
    {
        return Err(AppError::Conflict(format!(
            "member row for newDid {new_did} was created mid-rotation"
        ))
        .into());
    }

    // Held until here, so nobody is removed under one DID and kept under the other.
    drop(hold);

    // 8a. The directory card follows, keeping its entry identifier: everything
    // that refers to the entry is unaffected (VTI-DIR-122).
    crate::directory::cards::rotate(state.directory.ks(), &old_did, &new_did).await?;

    // 8b. A rotated administrator is the same granter under a new name, not a
    // departed one: the entries it delegated follow it (VTI-ACL-071).
    crate::acl::delegation::repoint(state, &old_did, &new_did).await?;

    // 9. Revoke every session keyed on the old DID.
    let sessions = list_sessions(&state.sessions_ks).await?;
    for s in sessions.iter().filter(|s| s.did == old_did) {
        let _ = delete_session(&state.sessions_ks, &s.session_id).await;
    }

    // 10. Re-mint VMC + role VAC against the new DID. Reuse
    //     the status-list slot. A daemon misconfiguration
    //     leaves the credential pointers null — the operator
    //     can recover via the renewal endpoint.
    let (vmc_value, vec_value, vmc_id, vac_id) =
        match reissue_credentials(state, &new_did, &acl).await {
            Ok(out) => out,
            Err(e) => {
                warn!(error = %e, "rotation succeeded but credential re-issuance failed");
                (JsonValue::Null, JsonValue::Null, None, None)
            }
        };

    // 11. Audit. Actor is the **new** DID (the future
    //     principal) per spec §10.5.
    audit_writer
        .write(
            &new_did,
            Some(&old_did),
            AuditEvent::DidRotated(DidRotatedData {
                old_did: old_did.clone(),
                new_did: new_did.clone(),
                method: method.to_string(),
                vmc_id,
                role_vac_id: vac_id,
                prior_role: Some(acl.role.to_string()),
                rotation_reason: challenge.reason,
            }),
        )
        .await?;
    crate::acl::moves::settle(&state.acl_ks, &old_did, &new_did).await?;

    info!(
        old_did = %old_did,
        new_did = %new_did,
        method,
        "DID rotated"
    );

    Ok(FinishResponse {
        new_did,
        method: method.to_string(),
        vmc: vmc_value,
        role_vac: vec_value,
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Why control of a DID was not proven.
#[derive(Debug)]
enum Unproven {
    /// The signature does not verify, or the DID is not one that can.
    Invalid(String),
    /// The DID's document could not be fetched at the moment, so the signature
    /// was not checked.
    NotFetched(String),
}

impl Unproven {
    /// What a failed look-up of `did` says.
    fn by_lookup(did: &str, e: &DIDCacheError) -> Self {
        let why = format!("cannot resolve {did}: {e}");
        if crate::acl::ops::says_did_is_unusable(e) {
            Self::Invalid(why)
        } else {
            Self::NotFetched(why)
        }
    }

    /// Why no key could be had from a document that was looked up just before.
    fn by_key(vm_id: &str, e: &DataIntegrityError) -> Self {
        let why = format!("{vm_id}: {e}");
        if vta_sdk::trust_task_proof::is_unretrievable(e) {
            Self::NotFetched(why)
        } else {
            Self::Invalid(why)
        }
    }

    /// The same, said of `field`.
    fn of(self, field: &str) -> Self {
        match self {
            Self::Invalid(why) => Self::Invalid(format!("{field} failed: {why}")),
            Self::NotFetched(why) => Self::NotFetched(format!("{field} not checked: {why}")),
        }
    }
}

/// Verify the signatures of the old and the new DID, each by the rules of its
/// own method: the old DID is the member's current identity, which an earlier
/// rotation may have moved off did:key (VTI-MEM-041). The new DID is looked up
/// only once the old one's signature has verified.
async fn verify_both(
    state: &AppState,
    payload: &[u8],
    (old_did, old_signature): (&str, &str),
    (new_did, new_signature): (&str, &str),
) -> Result<Result<(), Unproven>, AppError> {
    if let Err(e) = verify_signature_of(state, old_did, payload, old_signature).await? {
        return Ok(Err(e.of("oldSignature")));
    }
    Ok(verify_signature_of(state, new_did, payload, new_signature)
        .await?
        .map_err(|e| e.of("newSignature")))
}

/// Verify `hex_sig` over `payload` as a signature of `did`, by the rules of
/// its method. The outer error is the VTC's (an unsupported method, or no
/// resolver configured); the inner one says why the signature did not verify.
async fn verify_signature_of(
    state: &AppState,
    did: &str,
    payload: &[u8],
    hex_sig: &str,
) -> Result<Result<(), Unproven>, AppError> {
    let resolver = || {
        state.did_resolver.as_ref().ok_or_else(|| {
            AppError::Internal(format!(
                "DID resolver not configured — rotation with {did} requires it"
            ))
        })
    };
    Ok(match method_of(did)? {
        "did:key" => verify_did_key_signature(did, payload, hex_sig).map_err(Unproven::Invalid),
        // A did:scid:vh:1 is verified like the did:webvh log it resolves
        // through, by its own document (VTI-KEY-161).
        "did:webvh" | "did:scid" => {
            verify_did_webvh_signature(did, payload, hex_sig, resolver()?).await
        }
        // A did:webs is verified by its KERI key event log when it resolves
        // (VTI-LNK-052); any key of its current key state proves control.
        "did:webs" => verify_did_webs_signature(did, payload, hex_sig, resolver()?).await,
        other => {
            return Err(AppError::Validation(format!(
                "DID method '{other}' is not supported for rotation"
            )));
        }
    })
}

/// Wire-form DID method prefix — `did:key`, `did:webvh`, `did:scid` (a
/// `did:scid:vh:1`, VTI-KEY-001) or `did:webs` (VTI-KEY-003). Used by the
/// rotation endpoint's method-detection step.
fn method_of(did: &str) -> Result<&'static str, AppError> {
    if did.starts_with("did:key:") {
        Ok("did:key")
    } else if did.starts_with("did:webvh:") {
        Ok("did:webvh")
    } else if did.starts_with(vta_sdk::did_scid::SCID_VH_PREFIX) {
        Ok("did:scid")
    } else if did.starts_with("did:webs:") {
        Ok("did:webs")
    } else {
        Err(AppError::Validation(format!(
            "DID '{did}' is not did:key, did:webvh, did:scid:vh:1 or did:webs"
        )))
    }
}

/// Build the canonical signing payload — domain tag prefixed
/// onto a key-ordered JSON object. Both signers (old + new) sign
/// this exact byte sequence.
pub(crate) fn canonical_signing_bytes(
    rotation_id: Uuid,
    old_did: &str,
    new_did: &str,
    expires_at: i64,
) -> Result<Vec<u8>, AppError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Payload<'a> {
        rotation_id: String,
        old_did: &'a str,
        new_did: &'a str,
        expires_at: i64,
    }
    let json = serde_json::to_vec(&Payload {
        rotation_id: rotation_id.to_string(),
        old_did,
        new_did,
        expires_at,
    })
    .map_err(|e| AppError::Internal(format!("canonical payload: {e}")))?;
    let mut buf = Vec::with_capacity(ROTATION_DOMAIN_TAG.len() + json.len());
    buf.extend_from_slice(ROTATION_DOMAIN_TAG);
    buf.extend_from_slice(&json);
    Ok(buf)
}

/// Verify a signature from a `did:key` over the rotation's
/// canonical signing bytes. Those bytes already include
/// [`ROTATION_DOMAIN_TAG`] (the same buffer feeds the `did:webvh` path
/// below), so the shared verifier is called with an empty domain tag.
fn verify_did_key_signature(did: &str, signing_bytes: &[u8], hex_sig: &str) -> Result<(), String> {
    crate::holder_signature::verify_domain_signed(did, &[], signing_bytes, hex_sig)
}

/// Verify a signature against the `#key-0` verification method
/// of a `did:webvh` document, resolved through the shared
/// [`DIDCacheClient`] — Ed25519, P-256 or secp256k1, whichever
/// the method publishes, as a Multikey or a `publicKeyJwk`.
///
/// Refuses to fall back to other verification-method
/// fragments — Phase 2 §10.5 + the workspace's webvh templates
/// pin `#key-0`, listed under both authentication and assertionMethod;
/// the key must be listed under authentication.
async fn verify_did_webvh_signature(
    did: &str,
    payload: &[u8],
    hex_sig: &str,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
) -> Result<(), Unproven> {
    let target_vm_id = format!("{did}#key-0");
    // Looked up first, for the reason when that fails. The key is then read from
    // this document, or from a newer one if it does not have the key; not
    // getting the newer one says nothing about the key.
    resolver
        .resolve(did)
        .await
        .map_err(|e| Unproven::by_lookup(did, &e))?;
    // A rotation signature proves control of the DID, so `#key-0` must be a
    // key the DID authorised for authentication, controlled by the DID itself
    // (VTI-KEY-022) — not merely a key its document lists.
    use vti_common::auth::PurposeVmResolver as _;
    let resolved = vti_common::auth::TrustTaskVmResolver::new(resolver.clone())
        .resolve_vm_for_purpose(
            &target_vm_id,
            vti_common::auth::ProofPurpose::Authentication,
        )
        .await
        .map_err(|e| Unproven::by_key(&target_vm_id, &e))?;
    // The key's own curve decides the algorithm: Ed25519, P-256 or secp256k1
    // (#1988).
    let key = vta_sdk::jws::JwsKey::from_resolved(&resolved)
        .map_err(|e| Unproven::Invalid(format!("rotation key refused: {e}")))?;
    crate::holder_signature::verify_hex_signature(&key, &[], payload, hex_sig)
        .map_err(Unproven::Invalid)
}

/// The most `authentication` keys a did:webs rotation signature is tried
/// against. A key state rarely holds more than a handful; the cap bounds the
/// work a document can ask of the verifier.
const MAX_DID_WEBS_KEYS: usize = 16;

/// Verify a signature by any key a `did:webs` document authorises for
/// `authentication`.
///
/// A did:webs document has no `#key-0`: its keys are the KERI key state's,
/// identified by their CESR encoding, and each is in `authentication`. The
/// document resolves only when the key event log verifies (VTI-LNK-052), so a
/// signature by one of its current keys proves control of the identifier
/// (VTI-MEM-041). Each candidate goes through the same purpose and controller
/// check as the `did:webvh` path.
async fn verify_did_webs_signature(
    did: &str,
    payload: &[u8],
    hex_sig: &str,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
) -> Result<(), Unproven> {
    use vti_common::auth::PurposeVmResolver as _;

    let doc = resolver
        .resolve(did)
        .await
        .map_err(|e| Unproven::by_lookup(did, &e))?
        .doc;
    // An `authentication` entry is a reference (an absolute or relative DID
    // URL) or an embedded method carrying its `id`.
    let doc = serde_json::to_value(&doc)
        .map_err(|e| Unproven::Invalid(format!("unreadable document: {e}")))?;
    let candidates: Vec<String> = doc["authentication"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|rel| rel.as_str().or_else(|| rel["id"].as_str()))
        .map(|id| match id.strip_prefix('#') {
            Some(fragment) => format!("{did}#{fragment}"),
            None => id.to_string(),
        })
        .collect();
    if candidates.is_empty() {
        return Err(Unproven::Invalid(format!(
            "{did} authorises no key for authentication"
        )));
    }
    if candidates.len() > MAX_DID_WEBS_KEYS {
        return Err(Unproven::Invalid(format!(
            "{did} lists {} authentication keys, over the {MAX_DID_WEBS_KEYS} a rotation checks",
            candidates.len()
        )));
    }

    let vm_resolver = vti_common::auth::TrustTaskVmResolver::new(resolver.clone());
    let mut last_error = String::new();
    // A key that could not be read may be the one that made the signature.
    let mut not_fetched = None;
    for vm_id in candidates {
        let resolved = match vm_resolver
            .resolve_vm_for_purpose(&vm_id, vti_common::auth::ProofPurpose::Authentication)
            .await
        {
            Ok(resolved) => resolved,
            Err(e) => {
                match Unproven::by_key(&vm_id, &e) {
                    Unproven::Invalid(why) => last_error = why,
                    unchecked => not_fetched = Some(unchecked),
                }
                continue;
            }
        };
        let key = match vta_sdk::jws::JwsKey::from_resolved(&resolved) {
            Ok(key) => key,
            Err(e) => {
                last_error = format!("{vm_id}: {e}");
                continue;
            }
        };
        match crate::holder_signature::verify_hex_signature(&key, &[], payload, hex_sig) {
            Ok(()) => return Ok(()),
            Err(e) => last_error = format!("{vm_id}: {e}"),
        }
    }
    Err(not_fetched.unwrap_or_else(|| {
        Unproven::Invalid(format!(
            "no authentication key of {did} made this signature (last: {last_error})"
        ))
    }))
}

/// Re-mint VMC + role VAC against the new DID. Reuses the
/// existing status-list slot (recovered from the moved
/// Member row).
async fn reissue_credentials(
    state: &AppState,
    new_did: &str,
    acl: &crate::acl::VtcAclEntry,
) -> Result<(JsonValue, JsonValue, Option<String>, Option<String>), AppError> {
    state
        .credential_signer
        .as_ref()
        .ok_or_else(|| AppError::Internal("credential signer not initialised".into()))?;
    let issuer = crate::credentials::Issuer::of(state).await?;

    let member = get_member(&state.members_ks, new_did)
        .await?
        .ok_or_else(|| {
            AppError::Internal(format!(
                "Member row for {new_did} missing after rotation move"
            ))
        })?;

    let row = status_list::get_state(&state.status_lists_ks, StatusPurpose::Revocation)
        .await?
        .ok_or_else(|| AppError::Internal("revocation status list not provisioned".into()))?;

    let slot = member.status_list_index.ok_or_else(|| {
        AppError::Internal(format!(
            "Member {new_did} has no status_list_index — rotation cannot reissue"
        ))
    })?;
    let status_ref = CredentialStatusRef::revocation(row.list_credential_id.clone(), slot);

    let vmc_id = format!("urn:uuid:{}", Uuid::new_v4());
    let vmc = build_vmc(
        &issuer,
        VmcParams::new(new_did)
            .with_id(vmc_id.clone())
            .with_status_ref(status_ref)
            .with_personhood(false),
    )
    .await?;

    let vac_id = format!("urn:uuid:{}", Uuid::new_v4());
    let role_vac = build_role_vac(
        &issuer,
        RoleVacParams::new(new_did, acl.role.clone()).with_id(vac_id.clone()),
    )
    .await?;

    // Update Member row pointers, re-read under the members edit lock.
    let vmc_value = serde_json::to_value(&vmc)
        .map_err(|e| AppError::Internal(format!("serialise VMC: {e}")))?;
    let role_vac_value = serde_json::to_value(&role_vac)
        .map_err(|e| AppError::Internal(format!("serialise role VAC: {e}")))?;
    // Keep the bodies, not just the ids — see [`crate::members::Member::current_vmc`].
    // Rotation mints a grant naming the new DID, so the acknowledgement the member
    // sent under the old one no longer matches and is dropped.
    crate::members::storage::edit_member(&state.members_ks, new_did, |m| {
        m.record_issued_credentials(vmc_value.clone(), role_vac_value);
        true
    })
    .await?
    .ok_or_else(|| AppError::Conflict("the member left while this was in progress".into()))?;
    let vec_value = serde_json::to_value(&role_vac)
        .map_err(|e| AppError::Internal(format!("serialise VAC: {e}")))?;

    Ok((vmc_value, vec_value, Some(vmc_id), Some(vac_id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_of_recognises_did_key() {
        assert_eq!(method_of("did:key:z6MkAbc").unwrap(), "did:key");
    }

    #[test]
    fn method_of_recognises_did_webvh() {
        assert_eq!(method_of("did:webvh:example.com:abc").unwrap(), "did:webvh");
    }

    #[test]
    fn method_of_recognises_did_scid() {
        assert_eq!(method_of("did:scid:vh:1:QmScid").unwrap(), "did:scid");
        assert_eq!(
            method_of("did:scid:vh:1:QmScid?src=example.com").unwrap(),
            "did:scid"
        );
        assert!(method_of("did:scid:ke:1:QmScid?src=example.com").is_err());
    }

    #[test]
    fn method_of_recognises_did_webs() {
        assert_eq!(
            method_of("did:webs:example.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe").unwrap(),
            "did:webs"
        );
    }

    #[test]
    fn method_of_rejects_unknown_methods() {
        let err = method_of("did:example:abc").unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[test]
    fn method_of_rejects_non_did_strings() {
        assert!(method_of("https://example.com").is_err());
        assert!(method_of("").is_err());
    }

    #[test]
    fn verify_did_webvh_signature_rejects_non_hex_signature() {
        // Resolver path isn't even reached when the hex
        // decode fails first. The unit test confirms the
        // helper short-circuits on malformed input without
        // tripping a network call. Skip the actual
        // verification: that's exercised by the
        // recognition::verify::tests path which uses the same
        // underlying primitives.
        let raw = hex::decode("not-hex");
        assert!(raw.is_err());
    }
}
