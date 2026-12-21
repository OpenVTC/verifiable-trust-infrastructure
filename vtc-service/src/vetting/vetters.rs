//! Naming vetters (`vtc/vetting/vetters/grant/0.1`) and delivering a grant
//! again (`vtc/vetting/vetters/resend/0.2`).
//!
//! OpenVTC vetting design §10. A vetter is a member the community has issued a
//! **vetter role credential**: a DTG Verifiable Authority Credential, issued by
//! the community with `issuerScope` `public`, whose `authority` is
//! `{ scope: <community DID>, actions: ["role:vetter"], maxAttenuation: 0 }`
//! (vtc/vetting/vetters/grant/0.1 step 4), with a revocation slot on the shared
//! `Revocation` status list and a bounded validity. The grant is recorded as an
//! [`Endorsement`] row of type [`VETTER_GRANT_ROW_TYPE`] — the record the join
//! path counts statements against, and what `vtc/endorsements/revoke/0.1`
//! takes by `endorsementId` — with the signed credential kept on it, and the
//! credential is delivered to the member, who presents it to applicants
//! (`vta_sdk::vetting::eligibility`).
//!
//! A grant is withdrawn through `vtc/endorsements/revoke/0.1` like any other
//! endorsement, and every grant a member holds is revoked when they depart
//! ([`revoke_on_departure`]). Either way the vetter's profile goes with it
//! ([`super::profiles`]).
//!
//! ## Who grants
//!
//! An admin ([`grant`]), or the automatic-grant sweep when the community's
//! `vetter_eligibility` policy allows it ([`super::auto_grant`]). A row the
//! sweep issued carries `auto_granted`; the sweep revokes only those
//! ([`revoke_auto_grants`]), and an admin granting a member the sweep already
//! named adopts the grant, which the sweep then leaves alone.
//!
//! ## Granting converges
//!
//! While a member holds a live, unexpired vetter grant, granting again returns
//! that grant rather than minting a second credential on a second slot. The
//! check and the issuance run under one lock ([`GRANT_LOCK`]), so two
//! concurrent grants for the same member cannot both pass it.

use std::collections::HashMap;
use std::sync::LazyLock;

use serde_json::{Value as JsonValue, json};
use std::time::{Duration, SystemTime};
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;

use vta_sdk::protocols::members::AUTHORITY_CREDENTIAL_TYPE;
use vta_sdk::protocols::vetting::vetters::{
    grant::v0_1 as grant_wire, resend::v0_2 as resend_wire,
};
use vta_sdk::protocols::vetting::{
    CheckShape, DEFAULT_VETTER_GRANT_VALIDITY_SECONDS, GrantOrigin, VETTER_ROLE, VetterGrantRow,
    role_matches,
};
use vtc_audit::{
    AuditEvent, AuditWriter, CredentialIssuedData, CustomEndorsementRevokedData,
    StatusListFlippedData, VetterGrantResentData, VetterGrantedData,
};
use vti_common::error::AppError;

use super::profiles;
use crate::credentials::CredentialStatusRef;
use crate::credentials::delivery::deliver_credentials;
use crate::credentials::dtg::{into_typed, issue_role_action, issue_role_action_in};
use crate::endorsements::{
    Endorsement, VETTER_GRANT_ROW_TYPE, endorsements_by_type, endorsements_for_subject,
    get_endorsement_raw, mark_revoked, replace_if_unchanged, store_endorsement,
};
use crate::error::TaskError;
use crate::members::Member;
use crate::members::storage::get_member;
use crate::server::AppState;
use crate::status_list;

/// Serialises every check-then-act on a member's vetter standing: granting,
/// revoking on departure or by the sweep, and publishing or deleting a profile.
pub(crate) static GRANT_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// The outcome of a grant.
#[derive(Debug)]
pub struct VetterGrant {
    /// The wire answer.
    pub response: grant_wire::Response,
    /// The credential this call minted, or `None` when an existing live grant
    /// was returned instead.
    pub credential: Option<JsonValue>,
}

impl VetterGrant {
    /// `true` when this call issued a new grant.
    pub fn created(&self) -> bool {
        self.credential.is_some()
    }
}

/// Does `grant` name its subject in `role`, unrevoked, and valid at `at`?
///
/// `at` is when the grant is relied on — for a vetting statement, its
/// `validFrom`: a grant recorded after the statement was signed does not make
/// its issuer retroactively a vetter.
pub fn grant_covers(grant: &Endorsement, role: &str, at: SystemTime) -> bool {
    grant.endorsement_type == VETTER_GRANT_ROW_TYPE
        && grant.revoked_at.is_none()
        && grant.created_at <= at
        && grant.valid_until.is_none_or(|until| until >= at)
        && grant
            .claim
            .get("role")
            .and_then(JsonValue::as_str)
            .is_some_and(|held| role_matches(held, role))
}

/// Who issued `row`.
pub fn origin_of(row: &Endorsement) -> GrantOrigin {
    if row.auto_granted {
        GrantOrigin::Auto
    } else {
        GrantOrigin::Manual
    }
}

/// When `member` joined, to the whole second.
///
/// A grant's `created_at` is its credential's `validFrom`, which is written to
/// the second; `joined_at` keeps sub-seconds. Compared as they are, a grant made
/// in the same second the member joined reads as recorded *before* the
/// membership — so it was never live, and granting again issued a duplicate.
/// Every comparison of membership start against a credential timestamp goes
/// through this.
pub(crate) fn joined_at_second(member: &Member) -> SystemTime {
    vta_sdk::tt_time::truncate_to_seconds(member.joined_at)
}

/// Was `grant` recorded during `member`'s current membership?
pub(crate) fn recorded_during_membership(grant: &Endorsement, member: &Member) -> bool {
    grant.created_at >= joined_at_second(member)
}

/// A live vetter grant for `member`, now: recorded during this membership and
/// covering `now`.
fn is_live_for(grant: &Endorsement, member: &Member, now: SystemTime) -> bool {
    recorded_during_membership(grant, member) && grant_covers(grant, VETTER_ROLE, now)
}

/// The live vetter grant `did` holds, if they are a current member holding
/// one — the most recent when there are several.
pub async fn live_grant(
    state: &AppState,
    did: &str,
    now: SystemTime,
) -> Result<Option<Endorsement>, AppError> {
    let Some(member) = get_member(&state.members_ks, did)
        .await?
        .filter(|m| m.removed_at.is_none())
    else {
        return Ok(None);
    };
    live_grant_of(state, &member, now).await
}

async fn live_grant_of(
    state: &AppState,
    member: &Member,
    now: SystemTime,
) -> Result<Option<Endorsement>, AppError> {
    Ok(
        endorsements_for_subject(&state.endorsements_ks, &member.did, VETTER_GRANT_ROW_TYPE)
            .await?
            .into_iter()
            .rev()
            .find(|g| is_live_for(g, member, now)),
    )
}

/// Every live vetter grant, by member DID: one scan of the grants and one
/// member read per grantee, instead of a scan per vetter.
pub async fn live_grants(
    state: &AppState,
    now: SystemTime,
) -> Result<HashMap<String, Endorsement>, AppError> {
    let mut by_subject: HashMap<String, Vec<Endorsement>> = HashMap::new();
    for row in endorsements_by_type(&state.endorsements_ks, VETTER_GRANT_ROW_TYPE).await? {
        by_subject
            .entry(row.subject_did.clone())
            .or_default()
            .push(row);
    }
    let mut live = HashMap::new();
    for (did, grants) in by_subject {
        let Some(member) = get_member(&state.members_ks, &did)
            .await?
            .filter(|m| m.removed_at.is_none())
        else {
            continue;
        };
        if let Some(grant) = grants
            .into_iter()
            .rev()
            .find(|g| is_live_for(g, &member, now))
        {
            live.insert(did, grant);
        }
    }
    Ok(live)
}

/// Every vetter grant, newest first, as `GET /v1/vetting/vetters` reports it.
pub async fn grant_rows(state: &AppState) -> Result<Vec<VetterGrantRow>, AppError> {
    let now = vti_rooms::clock::now();
    let live = live_grants(state, now).await?;
    let profiles: HashMap<String, profiles::StoredProfile> =
        profiles::list_profiles(&state.vetter_profiles_ks)
            .await?
            .into_iter()
            .map(|p| (p.vetter_did.clone(), p))
            .collect();
    let mut rows: Vec<VetterGrantRow> =
        endorsements_by_type(&state.endorsements_ks, VETTER_GRANT_ROW_TYPE)
            .await?
            .into_iter()
            .filter(|row| {
                row.claim
                    .get("role")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|held| role_matches(held, VETTER_ROLE))
            })
            .map(|row| VetterGrantRow {
                endorsement_id: row.id.to_string(),
                live: live.get(&row.subject_did).is_some_and(|g| g.id == row.id),
                origin: origin_of(&row),
                profile: profiles.get(&row.subject_did).map(|p| p.summary()),
                member_did: row.subject_did,
                credential_id: row.credential_id,
                valid_from: row.created_at,
                valid_until: row.valid_until,
                revoked: row.revoked_at.is_some(),
                revoked_at: row.revoked_at,
            })
            .collect();
    rows.sort_by_key(|row| std::cmp::Reverse(row.valid_from));
    Ok(rows)
}

/// Refuse anyone without `vtc.vetting.manage` (vtc-admin-roles.md §4) — read
/// from the live ACL row, never a session.
///
/// Unqualified: a vetter grant is not yet tied to a criterion here, so a
/// vetting lead qualified to one criterion manages none of them until the
/// grant carries one (phase C2).
async fn require_admin(state: &AppState, actor_did: &str) -> Result<(), AppError> {
    crate::acl::require_capability(
        &state.acl_ks,
        actor_did,
        crate::acl::Capability::VettingManage,
        None,
    )
    .await
    .map(|_| ())
}

/// Name `body.member_did` a vetter on behalf of `actor_did`, an admin.
///
/// # Errors
///
/// [`AppError::Validation`] for a malformed body, the same carrying the
/// declared [`GRANT_ERR_NOT_MEMBER`] for a subject who is not a current
/// member, [`AppError::Forbidden`] for a non-admin actor, and
/// [`AppError::Internal`] when signing or the status list is unavailable.
pub async fn grant(
    state: &AppState,
    actor_did: &str,
    body: &grant_wire::Payload,
) -> Result<VetterGrant, TaskError> {
    body.check_shape()
        .map_err(|e| AppError::Validation(e.to_string()))?;
    // The schema's `minimum` has already refused a negative validity.
    let validity_seconds = body
        .validity_seconds
        .map(u64::try_from)
        .transpose()
        .map_err(|_| AppError::Validation("validitySeconds must not be negative".into()))?;
    require_admin(state, actor_did).await?;
    let grant = {
        let _guard = GRANT_LOCK.lock().await;
        grant_locked(
            state,
            actor_did,
            &body.member_did,
            validity_seconds,
            GrantOrigin::Manual,
        )
        .await?
    };
    if let Some(credential) = &grant.credential {
        deliver_grant(state, &body.member_did, credential).await;
    }
    Ok(grant)
}

/// Hand a newly issued grant credential to the messaging layer for its member.
///
/// Best effort, after the grant is durable, and never under [`GRANT_LOCK`]: a
/// slow or unreachable mediator must not hold up every other grant, revocation
/// and profile write. The record is what counts statements, so a member whose
/// wallet missed the credential is still a vetter, and can ask for it again
/// (`vtc/vetting/vetters/resend/0.2`).
pub(crate) async fn deliver_grant(state: &AppState, member_did: &str, credential: &JsonValue) {
    match into_typed(credential.clone(), "vetter role VAC") {
        Ok(typed) => {
            if let Err(e) = deliver_credentials(state, member_did, &[&typed]).await {
                warn!(member = %member_did, error = %e, "vetter role credential not delivered");
            }
        }
        Err(e) => {
            warn!(member = %member_did, error = %e, "vetter role credential not deliverable");
        }
    }
}

/// `vtc/vetting/vetters/grant:notMember` — `memberDid` is not an active member.
pub const GRANT_ERR_NOT_MEMBER: &str =
    vti_specs::vtc::vetting::vetters::grant::v0_1::error_codes::NOT_MEMBER.code;

/// Issue (or return) `member_did`'s vetter grant. The caller holds
/// [`GRANT_LOCK`] and has decided the actor may grant, and delivers a newly
/// issued credential ([`deliver_grant`]) once it has released the lock.
pub(crate) async fn grant_locked(
    state: &AppState,
    actor_did: &str,
    member_did: &str,
    validity_seconds: Option<u64>,
    origin: GrantOrigin,
) -> Result<VetterGrant, TaskError> {
    let audit_writer = state
        .audit_writer
        .as_ref()
        .ok_or_else(|| AppError::Internal("audit_writer not initialised".into()))?;
    let signer = state
        .credential_signer
        .as_ref()
        .ok_or_else(|| AppError::Internal("credential signer not configured".into()))?;
    let issuer = crate::credentials::Issuer::of(state).await?;

    let Some(member) = get_member(&state.members_ks, member_did)
        .await?
        .filter(|m| m.removed_at.is_none())
    else {
        // `vtc/vetting/vetters/grant:notMember`. Status and message as before.
        return Err(TaskError::declared(
            GRANT_ERR_NOT_MEMBER,
            AppError::Validation(format!(
                "{member_did} is not a current member of this community"
            )),
        ));
    };

    let now = vti_rooms::clock::now();
    if let Some(mut row) = live_grant_of(state, &member, now).await? {
        // An admin granting a member the sweep named adopts the grant: the
        // sweep revokes only its own, so from here it stays.
        if origin == GrantOrigin::Manual && row.auto_granted {
            row.auto_granted = false;
            store_endorsement(&state.endorsements_ks, &row).await?;
            info!(
                endorsement_id = %row.id,
                member = %member_did,
                "an admin adopted an automatic vetter grant"
            );
        }
        return Ok(VetterGrant {
            response: response_for(&row)?,
            credential: None,
        });
    }

    let id = Uuid::new_v4();
    let credential_id = format!("urn:uuid:{id}");
    let seconds = validity_seconds.unwrap_or(DEFAULT_VETTER_GRANT_VALIDITY_SECONDS);
    if i64::try_from(seconds).is_err() {
        return Err(AppError::Validation("validitySeconds is out of range".into()).into());
    }
    let validity = Duration::from_secs(seconds);

    // The slot is reserved (R2.1): pending until the row naming it is stored,
    // settled on a failure — released if the VTA signed nothing, kept (bit
    // set) if it may have.
    let signed_before = issuer.vta_signatures();
    let Some(reservation) = status_list::pending::Reservation::try_take(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await?
    else {
        return Err(AppError::Internal(
            "revocation status list is full — cannot allocate a slot for a vetter grant".into(),
        )
        .into());
    };
    let slot = reservation.slot();
    let list_credential_id = reservation.list_credential_id().to_string();
    let status_ref = CredentialStatusRef::revocation(list_credential_id.clone(), slot);

    // `role:vetter` at the community, `maxAttenuation` 0: who may vet is the
    // community's to decide personally (vtc/vetting/vetters/grant/0.1 step 4).
    let issued: Result<_, TaskError> = async {
        let credential = issue_role_action(
            &issuer,
            member_did,
            VETTER_ROLE,
            Some(&credential_id),
            Some(&status_ref),
            validity,
        )
        .await?;
        // The row carries the credential's own window, so what the community
        // counts against and what the member presents cannot disagree.
        let valid_from = timestamp(&credential, "validFrom")?;
        let valid_until = timestamp(&credential, "validUntil")?;
        Ok((credential, valid_from, valid_until))
    }
    .await;
    let (credential, valid_from, valid_until) = match issued {
        Ok(x) => x,
        Err(e) => {
            reservation
                .settle(issuer.vta_signatures() > signed_before)
                .await;
            return Err(e);
        }
    };

    let row = Endorsement {
        id,
        endorsement_type: VETTER_GRANT_ROW_TYPE.into(),
        issuer_did: signer.issuer_did().to_string(),
        subject_did: member_did.to_string(),
        claim: json!({ "role": VETTER_ROLE }),
        status_list_index: slot,
        credential_id: credential_id.clone(),
        created_at: valid_from,
        revoked_at: None,
        valid_until: Some(valid_until),
        auto_granted: origin == GrantOrigin::Auto,
        credential: Some(credential.clone()),
    };
    // From here the row's write settles the slot: it completes even if the
    // request is cancelled, and the boot sweep finds its owner.
    reservation.hand_over();
    if let Err(e) = store_endorsement(&state.endorsements_ks, &row).await {
        // Signed and not recorded: kept, since the credential names it.
        status_list::settle_unissued(
            &state.status_lists_ks,
            affinidi_status_list::StatusPurpose::Revocation,
            slot,
            &list_credential_id,
            true,
        )
        .await;
        return Err(e.into());
    }
    status_list::confirm_issued(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        slot,
    )
    .await;

    let granted = VetterGrantedData {
        endorsement_id: id.to_string(),
        status_list_index: slot,
    };
    audit_writer
        .write(
            actor_did,
            Some(member_did),
            match origin {
                GrantOrigin::Manual => AuditEvent::VetterGranted(granted),
                GrantOrigin::Auto => AuditEvent::VetterAutoGranted(granted),
            },
        )
        .await?;
    audit_writer
        .write(
            actor_did,
            Some(member_did),
            AuditEvent::VecIssued(CredentialIssuedData {
                credential_id: credential_id.clone(),
                credential_type: AUTHORITY_CREDENTIAL_TYPE.into(),
                valid_from: rfc3339(valid_from),
                valid_until: rfc3339(valid_until),
                status_list_index: Some(slot),
            }),
        )
        .await?;
    info!(
        endorsement_id = %id,
        member = %member_did,
        slot,
        origin = ?origin,
        "vetter role granted"
    );

    Ok(VetterGrant {
        response: response_for(&row)?,
        credential: Some(credential),
    })
}

/// Deliver `member_did`'s live vetter grant credential again, on behalf of
/// `actor_did` — the member themselves over `vtc/vetting/vetters/resend/0.2`,
/// or an admin.
///
/// "Delivered" means the credential was handed to the messaging layer for the
/// member, as on the grant path; it is not an acknowledgement from their wallet.
///
/// # Errors
///
/// [`AppError::NotFound`] when the member holds no live grant, or holds one
/// recorded before grant credentials were kept — the Trust Task dispatcher
/// answers either with `vtc/vetting/vetters/resend:notGranted`. A 503
/// [`AppError::ServiceError`] when the delivery could not be handed to the
/// transport — answered with the framework's `unavailable`.
pub async fn resend(
    state: &AppState,
    actor_did: &str,
    member_did: &str,
) -> Result<resend_wire::Response, AppError> {
    let not_granted = || AppError::NotFound(format!("{member_did} holds no live vetter grant"));
    let mut row = live_grant(state, member_did, vti_rooms::clock::now())
        .await?
        .ok_or_else(not_granted)?;
    // A write landing between the read and the re-issue (a revocation)
    // refuses ours; read again, and the grant is either still live or gone.
    let mut settled = false;
    for _ in 0..2 {
        match reissue_if_stale(state, actor_did, &row).await? {
            Reissue::Current => settled = true,
            Reissue::Reissued(fresh) => {
                row = *fresh;
                settled = true;
            }
            Reissue::Raced => {
                row = live_grant(state, member_did, vti_rooms::clock::now())
                    .await?
                    .ok_or_else(not_granted)?;
            }
        }
        if settled {
            break;
        }
    }
    if !settled {
        return Err(AppError::ServiceError {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            message: "the vetter grant kept changing while it was being re-issued; ask again"
                .into(),
        });
    }
    let credential = row.credential.clone().ok_or_else(|| {
        AppError::NotFound(format!(
            "{member_did}'s vetter grant was recorded before grant credentials were kept; \
             revoke it and grant again to re-issue the credential"
        ))
    })?;
    let valid_until = row
        .valid_until
        .ok_or_else(|| AppError::Internal("vetter grant row has no validUntil".into()))?;
    let typed = into_typed(credential, "vetter role VAC")?;
    if let Err(e) = deliver_credentials(state, member_did, &[&typed]).await {
        warn!(member = %member_did, error = %e, "vetter grant credential could not be delivered again");
        return Err(AppError::ServiceError {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            message: "the credential could not be handed to the transport for delivery".into(),
        });
    }

    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor_did,
                Some(member_did),
                AuditEvent::VetterGrantResent(VetterGrantResentData {
                    endorsement_id: row.id.to_string(),
                    credential_id: row.credential_id.clone(),
                }),
            )
            .await?;
    }
    info!(member = %member_did, endorsement_id = %row.id, "vetter grant credential queued for delivery again");
    resend_wire::Response::try_from(
        resend_wire::Response::builder()
            .credential_id(row.credential_id)
            .valid_until(vta_sdk::tt_time::stamp(valid_until)),
    )
    .map_err(|e| AppError::Internal(format!("vetter resend response: {e}")))
}

/// [`resend`] for `POST /v1/vetting/vetters/{memberDid}/resend`: admins only.
pub async fn resend_as_admin(
    state: &AppState,
    actor_did: &str,
    member_did: &str,
) -> Result<resend_wire::Response, AppError> {
    require_admin(state, actor_did).await?;
    resend(state, actor_did, member_did).await
}

/// What [`reissue_if_stale`] did.
enum Reissue {
    /// The stored credential already names the status list the VTC serves.
    Current,
    /// The credential was re-signed and the row updated; this is the new row.
    Reissued(Box<Endorsement>),
    /// The row changed after it was read; nothing was written.
    Raced,
}

/// Re-sign `row`'s credential if its `credentialStatus` names a status list
/// URL the VTC no longer serves.
///
/// A resend delivers the stored credential, and a grant issued before
/// `public_url` changed still names the old list URL after the list itself
/// was re-pointed (#2087). No holder can establish that credential's status,
/// so openvtc refuses it — and every resend replayed the same refusal. The
/// re-issue keeps the credential's id, its revocation slot and its validity
/// window; only the list URL changes, and with it the proof.
///
/// The row is written only if nothing else wrote it since it was read, so a
/// revocation that lands meanwhile is never overwritten ([`Reissue::Raced`]).
async fn reissue_if_stale(
    state: &AppState,
    actor_did: &str,
    row: &Endorsement,
) -> Result<Reissue, AppError> {
    let Some(credential) = row.credential.as_ref() else {
        return Ok(Reissue::Current);
    };
    let Some(named) = credential
        .pointer("/credentialStatus/statusListCredential")
        .and_then(JsonValue::as_str)
    else {
        return Ok(Reissue::Current);
    };
    let served = status_list::get_state(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await?
    .ok_or_else(|| AppError::Internal("revocation status list is not provisioned".into()))?
    .list_credential_id;
    if named == served {
        return Ok(Reissue::Current);
    }

    let Some((stored, current)) = get_endorsement_raw(&state.endorsements_ks, row.id).await? else {
        return Ok(Reissue::Raced);
    };
    if current != *row {
        return Ok(Reissue::Raced);
    }
    state
        .credential_signer
        .as_ref()
        .ok_or_else(|| AppError::Internal("credential signer not configured".into()))?;
    let issuer = crate::credentials::Issuer::of(state).await?;
    let valid_until = row
        .valid_until
        .ok_or_else(|| AppError::Internal("vetter grant row has no validUntil".into()))?;
    let status_ref = CredentialStatusRef::revocation(served.clone(), row.status_list_index);
    let reissued = issue_role_action_in(
        &issuer,
        &row.subject_did,
        VETTER_ROLE,
        Some(&row.credential_id),
        Some(&status_ref),
        row.created_at,
        valid_until,
    )
    .await?;
    let mut fresh = row.clone();
    fresh.credential = Some(reissued);
    if !replace_if_unchanged(&state.endorsements_ks, stored, &fresh).await? {
        return Ok(Reissue::Raced);
    }

    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor_did,
                Some(&row.subject_did),
                AuditEvent::VecIssued(CredentialIssuedData {
                    credential_id: row.credential_id.clone(),
                    credential_type: AUTHORITY_CREDENTIAL_TYPE.into(),
                    valid_from: rfc3339(row.created_at),
                    valid_until: rfc3339(valid_until),
                    status_list_index: Some(row.status_list_index),
                }),
            )
            .await?;
    }
    info!(
        member = %row.subject_did,
        endorsement_id = %row.id,
        from = %named,
        to = %served,
        "vetter grant re-signed under the status list's current URL"
    );
    Ok(Reissue::Reissued(Box::new(fresh)))
}

/// Revoke the live grants the sweep issued `member_did`, and their profile when
/// no live grant is left. Returns how many grants were revoked.
pub(crate) async fn revoke_auto_grants(
    state: &AppState,
    actor_did: &str,
    member_did: &str,
) -> Result<u32, AppError> {
    let writer = state
        .audit_writer
        .as_ref()
        .ok_or_else(|| AppError::Internal("audit_writer not initialised".into()))?;
    let _guard = GRANT_LOCK.lock().await;
    let now = vti_rooms::clock::now();
    let own: Vec<Endorsement> =
        endorsements_for_subject(&state.endorsements_ks, member_did, VETTER_GRANT_ROW_TYPE)
            .await?
            .into_iter()
            .filter(|g| g.auto_granted && grant_covers(g, VETTER_ROLE, now))
            .collect();
    let mut revoked = 0u32;
    for grant in own {
        let slot = grant.status_list_index;
        status_list::with_locked(
            &state.status_lists_ks,
            affinidi_status_list::StatusPurpose::Revocation,
            move |sl| {
                status_list::flip(sl, slot, true)
                    .map_err(|e| AppError::Internal(format!("flip status-list bit {slot}: {e}")))
            },
        )
        .await?;
        if let Some(row) = mark_revoked(&state.endorsements_ks, grant.id).await? {
            audit_revoked_grant(writer, actor_did, member_did, &row).await?;
            revoked += 1;
            info!(endorsement_id = %row.id, member = %member_did, "automatic vetter grant revoked");
        }
    }
    if revoked > 0 {
        profiles::delete_unless_granted_locked(
            state,
            actor_did,
            member_did,
            profiles::DELETED_GRANT_REVOKED,
        )
        .await?;
    }
    Ok(revoked)
}

/// Revoke every live community role grant `subject_did` holds: flip each
/// slot, then mark the row. Deletes their vetter profile. Returns the rows
/// revoked, for the caller to audit.
///
/// Best effort per grant, like the membership credential's flip on departure:
/// the member is already gone, so a grant whose flip fails is logged and left
/// for an operator rather than unwinding the departure. It stops counting
/// statements regardless, because eligibility requires a current member.
pub(crate) async fn revoke_on_departure(
    state: &AppState,
    actor_did: &str,
    subject_did: &str,
) -> Vec<Endorsement> {
    // Under the grant lock: a grant that passed its member check just before
    // the departure has stored its row by now, and one that has not yet run
    // will find no current member.
    let _guard = GRANT_LOCK.lock().await;
    let grants = match endorsements_for_subject(
        &state.endorsements_ks,
        subject_did,
        VETTER_GRANT_ROW_TYPE,
    )
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!(subject = %subject_did, error = %e, "could not read role grants on departure");
            return Vec::new();
        }
    };
    let mut revoked = Vec::new();
    for grant in grants.into_iter().filter(|g| !g.is_revoked()) {
        let slot = grant.status_list_index;
        let flipped = status_list::with_locked(
            &state.status_lists_ks,
            affinidi_status_list::StatusPurpose::Revocation,
            move |sl| {
                status_list::flip(sl, slot, true)
                    .map_err(|e| AppError::Internal(format!("flip status-list bit {slot}: {e}")))
            },
        )
        .await;
        if let Err(e) = flipped {
            warn!(
                subject = %subject_did,
                endorsement_id = %grant.id,
                slot,
                error = %e,
                "could not revoke a role grant on departure — operator must revoke it"
            );
            continue;
        }
        match mark_revoked(&state.endorsements_ks, grant.id).await {
            Ok(Some(row)) => revoked.push(row),
            Ok(None) => {}
            Err(e) => warn!(
                subject = %subject_did,
                endorsement_id = %grant.id,
                error = %e,
                "role grant's bit flipped but its row was not marked revoked"
            ),
        }
    }
    // A departed member is listed nowhere, so their profile has nothing left
    // to say — and would say it again were the DID readmitted.
    if let Err(e) = profiles::delete_unless_granted_locked(
        state,
        actor_did,
        subject_did,
        profiles::DELETED_DEPARTED,
    )
    .await
    {
        warn!(subject = %subject_did, error = %e, "could not delete a departed vetter's profile");
    }
    revoked
}

/// The two envelopes a revoked grant is accounted with, as for any revoked
/// endorsement: `CustomEndorsementRevoked` + `StatusListFlipped`.
pub(crate) async fn audit_revoked_grant(
    writer: &AuditWriter,
    actor_did: &str,
    subject_did: &str,
    grant: &Endorsement,
) -> Result<(), AppError> {
    writer
        .write(
            actor_did,
            Some(subject_did),
            AuditEvent::CustomEndorsementRevoked(CustomEndorsementRevokedData {
                endorsement_id: grant.id.to_string(),
                endorsement_type: grant.endorsement_type.clone(),
            }),
        )
        .await?;
    writer
        .write(
            actor_did,
            Some(subject_did),
            AuditEvent::StatusListFlipped(StatusListFlippedData {
                purpose: affinidi_status_list::StatusPurpose::Revocation.to_string(),
                index: grant.status_list_index,
                revoked: true,
            }),
        )
        .await?;
    Ok(())
}

fn response_for(row: &Endorsement) -> Result<grant_wire::Response, AppError> {
    let valid_until = row
        .valid_until
        .ok_or_else(|| AppError::Internal("vetter grant row has no validUntil".into()))?;
    grant_wire::Response::try_from(
        grant_wire::Response::builder()
            .endorsement_id(row.id.to_string())
            .credential_id(row.credential_id.clone())
            .valid_from(vta_sdk::tt_time::stamp(row.created_at))
            .valid_until(vta_sdk::tt_time::stamp(valid_until)),
    )
    .map_err(|e| AppError::Internal(format!("vetter grant response: {e}")))
}

fn timestamp(credential: &JsonValue, member: &str) -> Result<SystemTime, AppError> {
    credential
        .get(member)
        .and_then(JsonValue::as_str)
        .and_then(vti_rooms::clock::parse_rfc3339)
        .ok_or_else(|| AppError::Internal(format!("issued vetter grant has no {member}")))
}

fn rfc3339(t: SystemTime) -> String {
    vti_rooms::clock::rfc3339_secs(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant_row(role: &str, created: SystemTime, until: Option<SystemTime>) -> Endorsement {
        let id = Uuid::new_v4();
        Endorsement {
            id,
            endorsement_type: VETTER_GRANT_ROW_TYPE.into(),
            issuer_did: "did:webvh:vtc".into(),
            subject_did: "did:key:zCarol".into(),
            claim: json!({ "role": role }),
            status_list_index: 1,
            credential_id: format!("urn:uuid:{id}"),
            created_at: created,
            revoked_at: None,
            valid_until: until,
            auto_granted: false,
            credential: None,
        }
    }

    #[test]
    fn a_grant_covers_a_statement_signed_while_it_stood() {
        let now = vti_rooms::clock::now();
        let g = grant_row(
            "vetter",
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(864000)),
            Some(vti_rooms::clock::add(
                now,
                std::time::Duration::from_secs(864000),
            )),
        );
        assert!(grant_covers(&g, "vetter", now));
        assert!(grant_covers(&g, "custom:vetter", now));
        assert!(!grant_covers(&g, "moderator", now));
    }

    #[test]
    fn a_grant_does_not_reach_back_before_it_was_recorded() {
        let now = vti_rooms::clock::now();
        let g = grant_row(
            "vetter",
            now,
            Some(vti_rooms::clock::add(
                now,
                std::time::Duration::from_secs(864000),
            )),
        );
        assert!(!grant_covers(
            &g,
            "vetter",
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(60))
        ));
    }

    #[test]
    fn an_expired_or_revoked_grant_covers_nothing() {
        let now = vti_rooms::clock::now();
        let g = grant_row(
            "vetter",
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(864000)),
            Some(vti_rooms::clock::sub(
                now,
                std::time::Duration::from_secs(86400),
            )),
        );
        assert!(!grant_covers(&g, "vetter", now));
        assert!(grant_covers(
            &g,
            "vetter",
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(172800))
        ));

        let mut g = grant_row(
            "vetter",
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(864000)),
            None,
        );
        assert!(grant_covers(&g, "vetter", now));
        g.revoked_at = Some(now);
        assert!(
            !grant_covers(
                &g,
                "vetter",
                vti_rooms::clock::sub(now, std::time::Duration::from_secs(432000))
            ),
            "revocation withdraws a grant for statements signed before it too"
        );
    }

    #[test]
    fn only_community_role_rows_are_grants() {
        let now = vti_rooms::clock::now();
        let mut g = grant_row(
            "vetter",
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(86400)),
            None,
        );
        g.endorsement_type = "https://example.com/v1/skills/rust".into();
        assert!(!grant_covers(&g, "vetter", now));
    }

    #[test]
    fn a_grant_from_before_this_membership_is_not_live() {
        let now = vti_rooms::clock::now();
        let mut member = Member::fresh("did:key:zCarol");
        member.joined_at = vti_rooms::clock::sub(now, std::time::Duration::from_secs(432000));
        let old = grant_row(
            "vetter",
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(2592000)),
            None,
        );
        assert!(!is_live_for(&old, &member, now));
        let current = grant_row(
            "vetter",
            vti_rooms::clock::sub(now, std::time::Duration::from_secs(86400)),
            None,
        );
        assert!(is_live_for(&current, &member, now));
    }

    /// A grant made in the same second the member joined is live. The grant's
    /// time comes from a second-precision `validFrom`, so it can sort before a
    /// sub-second `joined_at` from that same second.
    #[test]
    fn a_grant_made_in_the_second_the_member_joined_is_live() {
        let now = vta_sdk::tt_time::truncate_to_seconds(vti_rooms::clock::now());
        let mut member = Member::fresh("did:key:zCarol");
        member.joined_at = now + Duration::from_millis(900);
        let same_second = grant_row("vetter", now, None);
        assert!(
            same_second.created_at < member.joined_at,
            "the precondition"
        );
        assert!(is_live_for(
            &same_second,
            &member,
            vti_rooms::clock::add(now, std::time::Duration::from_secs(1))
        ));

        let second_before = grant_row("vetter", now - Duration::from_secs(1), None);
        assert!(
            !is_live_for(
                &second_before,
                &member,
                vti_rooms::clock::add(now, std::time::Duration::from_secs(1))
            ),
            "a grant from the second before still predates the membership"
        );
    }

    #[test]
    fn the_origin_follows_the_row() {
        let now = vti_rooms::clock::now();
        let mut g = grant_row("vetter", now, None);
        assert_eq!(origin_of(&g), GrantOrigin::Manual);
        g.auto_granted = true;
        assert_eq!(origin_of(&g), GrantOrigin::Auto);
        let wire = serde_json::to_value(&g).unwrap();
        assert_eq!(wire["autoGranted"], true);
        g.auto_granted = false;
        let wire = serde_json::to_value(&g).unwrap();
        assert!(wire.get("autoGranted").is_none());
        assert!(wire.get("credential").is_none());
    }
}
