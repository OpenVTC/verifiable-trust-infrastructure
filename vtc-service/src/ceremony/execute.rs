//! The Effects executor — apply an [`EffectPlan`] against `AppState`
//! (ceremony-pipeline design §5, the "apply" half of the effect
//! stage).
//!
//! [`super::effects::plan`] produced a typed *intent*; this is where
//! that intent becomes state. It is the **only** stage that mutates
//! community state, and it is driven solely by the verdict-derived
//! plan. The pure decision spine (verify → evaluate → invariant →
//! decide → plan) is all testable without I/O; this module is the
//! single I/O seam.
//!
//! ## Single entry point, shared by the bespoke flow
//!
//! [`apply`] is the one executor. The MVP's manual join-approve route
//! ([`crate::join::ops::decide::decide`]) is refactored
//! to go through it too — it builds an [`EffectPlan::Admit`] and calls
//! [`apply`], so the pipeline genuinely supersedes the bespoke write
//! path rather than duplicating it. The approve route's integration
//! tests therefore exercise the [`EffectPlan::Admit`] arm end-to-end.
//!
//! ## What's wired
//!
//! - **Admit** (join) — write the ACL row + Member record, issue the
//!   VMC + role VAC, flip the status-list slot. Fully wired; the
//!   manual approve route goes through it.
//! - **Depart** (leave) — enforce the no-last-admin invariant, delete
//!   the ACL row, apply the disposition to the Member row, and revoke
//!   the credential (flip the revocation bit). Fully wired; the
//!   `DELETE /v1/members/{me,did}` removal routes go through it.
//! - **Remint** (role-change) — change the ACL role in place + re-mint
//!   the role VAC, enforcing no-last-admin on demotion. Fully wired;
//!   the `PATCH /v1/members/{did}` role change goes through it.
//! - **NoStateChange** (deny / refer / request_more) — no-op.
//! - **Project** (directory) — not handled here: the directory route
//!   serializes the projection into its HTTP response inline, so a
//!   `Project` plan reaching the executor is a caller bug.

use std::sync::LazyLock;

use affinidi_status_list::StatusPurpose;
use affinidi_vc::VerifiableCredential;
use tokio::sync::Mutex;
use tracing::warn;
use uuid::Uuid;
use vti_common::error::AppError;

use super::effects::EffectPlan;
use crate::acl::{VtcAclEntry, VtcRole, delete_acl_entry, get_acl_entry};
use crate::auth::session::now_epoch;
use crate::credentials::{
    CredentialStatusRef, RoleVacParams, VmcParams, build_role_vac, build_vmc,
};
use crate::members::{Disposition, Member, delete_member, get_member, store_member};
use crate::server::AppState;
use crate::status_list;

/// Process-wide mutex serialising member-state mutations — admit,
/// depart, and role-change — so each check-then-write is one atomic
/// critical section. Departures can't both pass the "would this leave
/// zero admins?" check and both delete; admits can't both pass the
/// "no existing ACL row" check and both mint a VMC + burn a status-list
/// slot (P0.15). (fjall isn't multi-process safe regardless, so a
/// process-wide lock is the right grain.)
static LAST_ADMIN_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Take [`LAST_ADMIN_LOCK`] for a write that can end an admin outside this
/// executor — `acl/revoke`, an `acl/grant` rewrite — so it serialises with
/// `depart` and `remint` and the admin-set checks they all make
/// (`crate::acl::admin_consent::check_attrition`) see one another's writes.
pub(crate) async fn lock_admin_set() -> tokio::sync::MutexGuard<'static, ()> {
    LAST_ADMIN_LOCK.lock().await
}

/// What the executor did. Carries back whatever the caller needs to
/// audit + respond — currently the credentials minted on admit.
#[derive(Debug)]
pub enum EffectOutcome {
    /// A member was admitted; carries the issued credentials so the
    /// caller can audit them and hand them to the applicant. Boxed —
    /// the two VCs make this variant far larger than the others.
    Admitted(Box<AdmitOutcome>),
    /// A member departed; carries the applied disposition + the
    /// revocation slot that was flipped (for the caller's audit).
    Departed(DepartOutcome),
    /// A member's role was changed in place; carries the previous role
    /// + the re-minted role VAC. Boxed — the VC makes it large.
    Reminted(Box<RemintOutcome>),
    /// No state was changed (the verdict was deny / refer /
    /// request_more).
    None,
}

/// The credentials minted when a member is admitted.
#[derive(Debug)]
pub struct AdmitOutcome {
    pub vmc: VerifiableCredential,
    pub role_vac: VerifiableCredential,
    pub status_list_index: u32,
}

/// The result of an in-place role change.
#[derive(Debug)]
pub struct RemintOutcome {
    /// The role the subject held before the change (for the caller's
    /// `RoleChanged` audit).
    pub previous_role: VtcRole,
    /// The role VAC re-minted at the new role. The DID + VMC are
    /// unchanged; only the role assertion is re-issued.
    ///
    /// `None` when the subject holds an ACL entry but **no member row** — an
    /// integration or operator DID reached through `vtc/members/role/set`. A role
    /// VAC asserts community membership at a role; there is nobody to assert
    /// it about and nothing to repoint, and minting one anyway would make an
    /// ACL role change impossible on a VTC without a credential signer.
    pub role_vac: Option<VerifiableCredential>,
}

/// The result of a member departure.
#[derive(Debug)]
pub struct DepartOutcome {
    /// The disposition that was applied to the Member row (resolved to
    /// a concrete value — never `PolicyDefault`).
    pub disposition: Disposition,
    /// The revocation status-list slot that was flipped, if the member
    /// held one and the flip succeeded. `None` if there was no slot or
    /// the best-effort flip failed (the ACL/Member removal still
    /// committed — a failed flip is logged, not unwound).
    pub revoked_slot: Option<u32>,
    /// Community role grants (vetter grants) the member held, now revoked:
    /// slot flipped and row marked. The caller audits each. Best effort, like
    /// the flip above — a grant that could not be revoked is logged.
    pub revoked_grants: Vec<crate::endorsements::Endorsement>,
}

/// Apply an effect plan.
///
/// `actor_did` is the authenticated initiator (the admin on the manual
/// approve path, the relayer/holder on a ceremony path) — recorded as
/// the ACL row's `created_by`. The caller owns audit + the HTTP
/// response; this function owns the writes.
pub async fn apply(
    state: &AppState,
    plan: EffectPlan,
    actor_did: &str,
) -> Result<EffectOutcome, AppError> {
    match plan {
        EffectPlan::Admit {
            subject,
            role,
            // Obligations (e.g. `reciprocate_vmc` to form the
            // bidirectional membership edge) are not yet discharged —
            // the reciprocal-VMC handshake lands with the join
            // ceremony route.
            obligations: _,
            publish_consent,
            label,
        } => {
            let role = parse_role(&role)?;
            let outcome = admit(state, &subject, role, publish_consent, label, actor_did).await?;
            Ok(EffectOutcome::Admitted(Box::new(outcome)))
        }
        EffectPlan::Enrol { subject } => {
            let outcome = enrol(state, &subject).await?;
            Ok(EffectOutcome::Admitted(Box::new(outcome)))
        }
        EffectPlan::Depart {
            subject,
            disposition,
        } => {
            let disposition = parse_disposition(disposition.as_deref());
            let outcome = depart(state, &subject, disposition, actor_did).await?;
            crate::admin_actions::record_effect(state).await;
            Ok(EffectOutcome::Departed(outcome))
        }
        EffectPlan::Remint { subject, role } => {
            let role = parse_role(&role)?;
            let outcome = remint_from(state, &subject, role, None)
                .await
                .map_err(AppError::from)?;
            Ok(EffectOutcome::Reminted(Box::new(outcome)))
        }
        EffectPlan::NoStateChange => Ok(EffectOutcome::None),
        EffectPlan::Project { .. } => Err(AppError::Internal(
            "directory projection is applied by the route, not the effect executor".into(),
        )),
    }
}

/// Parse the policy-granted role string into a [`VtcRole`]. The
/// privilege ceiling already rejected an `admin` grant on join before
/// the plan was built, so this is the final wire-form parse.
fn parse_role(role: &str) -> Result<VtcRole, AppError> {
    let parsed = role.parse::<VtcRole>().map_err(|_| {
        AppError::Validation(format!("effect plan carries an unknown role: {role}"))
    })?;
    parsed.refuse_unassignable()?;
    Ok(parsed)
}

/// Admit a DID as a member: write the ACL row + Member record, issue
/// the VMC + role VAC, flip the status-list slot.
///
/// Writes the ACL first (the auth-gating truth), then the Member row,
/// then issues credentials and stamps their ids back onto the member.
/// A failure partway leaves the safer state (auth path works; metadata
/// reconcilable by the next admin action).
///
/// The existence check + writes run under [`LAST_ADMIN_LOCK`], matching
/// `depart`/`remint` — without it two concurrent admits for the same DID
/// (two approved `Pending`s, or a submit auto-admit racing an approve)
/// both observe "no ACL row" and both proceed, minting two VMCs and
/// burning two status-list slots (P0.15). With the lock, the loser sees
/// the row the winner wrote and gets a `Conflict`.
///
/// `publish_consent` is the applicant's `registryConsent`, written onto the
/// Member row in its *first* store, so no reader ever sees the new row without
/// it. The same guard means
/// admission never overwrites a live member's consent (a live member holds an
/// ACL row, so the admit is a `Conflict`); a re-admission follows a departure,
/// whose tombstone already cleared the old consent, and the new application's
/// answer is the only one that applies to the new membership.
async fn admit(
    state: &AppState,
    subject_did: &str,
    role: VtcRole,
    publish_consent: bool,
    label: Option<String>,
    actor_did: &str,
) -> Result<AdmitOutcome, AppError> {
    let _guard = LAST_ADMIN_LOCK.lock().await;

    // A non-member's `application` entry — held only for the git rights it
    // carries (the bridge, an external signer) — is not a membership: joining
    // turns it into one and keeps those grants. Anything else is a member.
    let _git = crate::git_ns::store::write_lock().await;
    let created_at = now_epoch();
    // Written only while the row is still what was read here — absent, or the
    // `application` entry whose grants it keeps — so an entry created or
    // changed meanwhile is never replaced.
    crate::acl::upsert_acl_entry(
        &state.acl_ks,
        subject_did,
        crate::acl::AclWriteRetry::attempts(),
        |stored| {
            let prior_grants = match stored {
                Some(e) if e.is_application() => e.resource_grants,
                Some(_) => {
                    return Err(AppError::Conflict(format!(
                        "{subject_did} already has an ACL row; refusing to admit a duplicate \
                         membership"
                    )));
                }
                None => Vec::new(),
            };
            Ok((
                Some(admitted_entry(
                    subject_did,
                    &role,
                    label.clone(),
                    created_at,
                    actor_did,
                    prior_grants,
                )),
                (),
            ))
        },
    )
    .await?;
    drop(_git);

    create_membership(state, subject_did, role, publish_consent).await
}

/// The entry [`admit`] writes: a membership at `role`, carrying the
/// resource grants an `application` entry held.
fn admitted_entry(
    subject_did: &str,
    role: &VtcRole,
    label: Option<String>,
    created_at: u64,
    actor_did: &str,
    prior_grants: Vec<crate::acl::resource_grant::ResourceGrant>,
) -> VtcAclEntry {
    VtcAclEntry {
        did: subject_did.to_string(),
        role: role.clone(),
        label,
        // The authority an invitation's role implies; an invitation naming a
        // role that implies any was bounded by its inviter's own when it was
        // issued (`join::invitations`, vtc-admin-roles.md §6.3).
        admin: role.implied_authority(),
        delegated_by: None,
        created_at,
        created_by: actor_did.to_string(),
        updated_at: None,
        updated_by: None,
        expires_at: None,
        resource_grants: prior_grants,
        group_grants: Vec::new(),
        label_set_by_subject: false,
        lineage: Default::default(),
        suspension: None,
    }
}

/// Make an existing ACL entry a membership: write the member record and issue
/// the VMC + role VAC at the entry's own role — the tail of [`admit`], with
/// the ACL entry left exactly as it is (role, authority, resource grants,
/// label, expiry).
///
/// Under [`LAST_ADMIN_LOCK`], as [`admit`] is, so two concurrent enrolments
/// of one DID — or an enrolment racing a join — cannot both find no member
/// record and both mint a VMC. Refused (`Conflict`) when the entry is gone, is
/// an `application` entry (a non-member holding git rights, which joins
/// through the join flow), or already has a member record, live or removed.
async fn enrol(state: &AppState, subject_did: &str) -> Result<AdmitOutcome, AppError> {
    let _guard = LAST_ADMIN_LOCK.lock().await;

    let entry = get_acl_entry(&state.acl_ks, subject_did)
        .await?
        .ok_or_else(|| {
            AppError::Conflict(format!(
                "{subject_did} has no ACL entry to make a membership of"
            ))
        })?;
    if entry.is_application() {
        return Err(AppError::Conflict(format!(
            "{subject_did}'s entry is an application entry (git rights for a non-member); it \
             becomes a membership through the join flow"
        )));
    }
    if let Some(existing) = get_member(&state.members_ks, subject_did).await? {
        return Err(AppError::Conflict(if existing.is_removed() {
            format!("{subject_did} has a removed member record; refusing to overwrite it")
        } else {
            format!("{subject_did} is already a member; refusing a duplicate membership")
        }));
    }

    create_membership(state, subject_did, entry.role, false).await
}

/// Write a fresh member record for `subject_did` and issue its membership
/// credentials (VMC + role VAC at `role`, one revocation-list slot) — what
/// every admission ends with, whichever door it came through. The caller holds
/// [`LAST_ADMIN_LOCK`] and has written (or checked) the ACL entry.
async fn create_membership(
    state: &AppState,
    subject_did: &str,
    role: VtcRole,
    publish_consent: bool,
) -> Result<AdmitOutcome, AppError> {
    let mut member = Member::fresh(subject_did);
    member.publish_consent = publish_consent;
    // A returning member's tombstone is overwritten in place, so the row count
    // the cached member count mirrors does not move (`depart` keeps tombstones
    // in it too).
    let new_row = {
        let _edit = crate::members::storage::edit_lock().await;
        let new_row = get_member(&state.members_ks, subject_did).await?.is_none();
        store_member(&state.members_ks, &member).await?;
        new_row
    };

    let (vmc, role_vac, reservation) = issue_member_credentials(state, subject_did, role).await?;
    let status_list_index = reservation.slot();
    let list_id = reservation.list_credential_id().to_string();
    // Keep the bodies, not just the ids: the member's acknowledgement carries a
    // digest of the grant, and an id cannot be digested. See
    // [`crate::members::Member::current_vmc`].
    let bodies = serde_json::to_value(&vmc)
        .map_err(|e| AppError::Internal(format!("serialise VMC: {e}")))
        .and_then(|vmc_value| {
            serde_json::to_value(&role_vac)
                .map(|role_vac_value| (vmc_value, role_vac_value))
                .map_err(|e| AppError::Internal(format!("serialise role VAC: {e}")))
        });
    let (vmc_value, role_vac_value) = match bodies {
        Ok(bodies) => bodies,
        Err(e) => {
            reservation.settle(true).await;
            return Err(e);
        }
    };
    // From here the guard steps back (rev3398c must-fix 1): the member write
    // completes even if this request is cancelled while awaiting it, so a
    // cancel must not keep (revoke) the slot of a member it may have recorded.
    // The reservation stays pending and is settled below, or at boot by the
    // sweep, which finds the owner if the write landed.
    reservation.hand_over();
    let recorded = crate::members::storage::edit_member(&state.members_ks, subject_did, |m| {
        m.status_list_index = Some(status_list_index);
        m.record_issued_credentials(vmc_value, role_vac_value);
        true
    })
    .await
    .and_then(|edited| {
        edited
            .ok_or_else(|| AppError::Conflict("the member left while this was in progress".into()))
    });
    if let Err(e) = recorded {
        // The credentials are signed and reached nobody: kept, never reused.
        status_list::settle_unissued(
            &state.status_lists_ks,
            StatusPurpose::Revocation,
            status_list_index,
            &list_id,
            true,
        )
        .await;
        return Err(e);
    }
    status_list::confirm_issued(
        &state.status_lists_ks,
        StatusPurpose::Revocation,
        status_list_index,
    )
    .await;

    // A new member row exists; keep the cached count in step (still under
    // LAST_ADMIN_LOCK, so it's serialised with the duplicate-admit guard).
    if new_row {
        state.member_count_inc();
    }

    Ok(AdmitOutcome {
        vmc,
        role_vac,
        status_list_index,
    })
}

/// Allocate a revocation-list slot, mint the VMC + role VAC at `role`,
/// persist the updated status-list state. Returns the signed VCs + the
/// allocated index.
///
/// The slot is reserved before the VCs are signed and released if either
/// fails to build and nothing naming it can have been signed, so a build
/// failure doesn't permanently burn a slot; one the VTA may have signed for is
/// kept (L-A). The status-list lock is never held while they are signed (S3).
pub(crate) async fn issue_member_credentials(
    state: &AppState,
    subject_did: &str,
    role: VtcRole,
) -> Result<
    (
        VerifiableCredential,
        VerifiableCredential,
        status_list::pending::Reservation,
    ),
    AppError,
> {
    state.credential_signer.as_ref().ok_or_else(|| {
        AppError::Internal(
            "credential signer not initialised — cannot mint VMC (run setup first)".into(),
        )
    })?;
    let issuer = crate::credentials::Issuer::of(state).await?;

    // Reserve the slot under the status-list lock, then let the lock go before
    // signing (S3): at key assurance level 2 the VMC and role VAC are each a
    // VTA round trip, and a revocation or suspension must never queue behind
    // them. The slot is persisted as assigned (which publishes nothing), so no
    // concurrent writer hands it out; a failure releases it unless the VTA may
    // have signed a credential naming it (L-A). The caller settles a success
    // with `confirm_issued` once the slot's owner is recorded; if the process
    // dies first, the boot sweep keeps the slot (L-B).
    let signed_before = issuer.vta_signatures();
    // Held until settled: a request cancelled while signing keeps the slot
    // rather than leaving its bit clear until the next boot.
    let reservation =
        status_list::pending::Reservation::take(&state.status_lists_ks, StatusPurpose::Revocation)
            .await?;
    let issued = async {
        let status_ref = CredentialStatusRef::revocation(
            reservation.list_credential_id().to_string(),
            reservation.slot(),
        );

        let vmc_id = format!("urn:uuid:{}", Uuid::new_v4());
        let vmc = build_vmc(
            &issuer,
            VmcParams::new(subject_did)
                .with_id(vmc_id)
                .with_status_ref(status_ref)
                .with_personhood(false),
        )
        .await?;

        let vac_id = format!("urn:uuid:{}", Uuid::new_v4());
        let role_vac = build_role_vac(
            &issuer,
            RoleVacParams::new(subject_did, role).with_id(vac_id),
        )
        .await?;

        // Issue-time schema validation: if the operator registered a
        // credentialSchema for these catalog types, the minted credentials must
        // conform before the slot is kept. No-op when no schema is registered
        // (seeded defaults carry none), so this is inert until an operator opts
        // in.
        let to_value = |vc| {
            serde_json::to_value(vc)
                .map_err(|e| AppError::Internal(format!("credential -> value: {e}")))
        };
        crate::schemas::validate_issued(&state.schemas_ks, &to_value(&vmc)?).await?;
        crate::schemas::validate_issued(&state.schemas_ks, &to_value(&role_vac)?).await?;
        Ok::<_, AppError>((vmc, role_vac))
    }
    .await;
    match issued {
        Ok((vmc, role_vac)) => Ok((vmc, role_vac, reservation)),
        Err(e) => {
            // Released only if the VTA cannot have signed anything naming the
            // slot (L-A); kept, never reused, otherwise.
            reservation
                .settle(issuer.vta_signatures() > signed_before)
                .await;
            Err(e)
        }
    }
}

/// Change a member's role in place: update the ACL row and re-mint the
/// role VAC at the new role. The DID + VMC are unchanged.
///
/// An entry whose administrative authority is what its community role implies
/// follows the role (the `acl/*/0.1` convention); one whose authority is stated
/// on its own keeps it. The move is bounded and gated before the plan is built
/// ([`super::orchestrate`]); here the attrition invariant runs under
/// [`LAST_ADMIN_LOCK`]: a move that would leave nobody holding
/// `vtc.roles.assign` is refused (`Conflict` → 409) before any write
/// (VTI-APV-009).
///
/// `expected` is the community role the caller read the subject at: when it is
/// given and the entry no longer holds it, nothing is written and the role it
/// does hold comes back as [`RemintError::StateMismatch`]. Checked here, under
/// the lock the write takes, so two concurrent moves of one subject cannot both
/// pass it (`vtc/members/role/set/0.1` item 14).
///
/// Records the effect for an approved action executing it
/// ([`crate::admin_actions::record_effect`]) once the write has landed.
pub async fn remint_from(
    state: &AppState,
    subject_did: &str,
    new_role: VtcRole,
    expected: Option<&VtcRole>,
) -> Result<RemintOutcome, RemintError> {
    let outcome = remint(state, subject_did, new_role, expected).await?;
    crate::admin_actions::record_effect(state).await;
    Ok(outcome)
}

/// Why a role move's write refused.
#[derive(Debug)]
pub enum RemintError {
    /// The entry holds `0`, not the role the move was read at.
    StateMismatch(VtcRole),
    /// The move would end the last holders of `vtc.roles.assign`
    /// (VTI-APV-009, [`crate::acl::admin_consent::check_attrition`]).
    LastRoleAssigner(AppError),
    /// Anything else.
    App(AppError),
}

impl From<AppError> for RemintError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// The answer a surface with no code of its own gives: both refusals are a
/// `409`, as they were before the move had a task declaring them.
impl From<RemintError> for AppError {
    fn from(e: RemintError) -> Self {
        match e {
            RemintError::StateMismatch(current) => AppError::Conflict(format!(
                "state mismatch: the subject currently holds role {current}"
            )),
            RemintError::LastRoleAssigner(e) | RemintError::App(e) => e,
        }
    }
}

async fn remint(
    state: &AppState,
    subject_did: &str,
    new_role: VtcRole,
    expected: Option<&VtcRole>,
) -> Result<RemintOutcome, RemintError> {
    let _guard = LAST_ADMIN_LOCK.lock().await;

    // The move is made to the entry as read and written only while the row is
    // still exactly that: when another writer changed it meanwhile (an
    // administrator's narrowing, a label), it is read again and every check
    // below runs again on what is stored, so their change is never undone.
    let mut retry = crate::acl::AclWriteRetry::attempts();
    let previous_role = loop {
        let (acl, bytes) = crate::acl::get_acl_entry_with_bytes(&state.acl_ks, subject_did)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("member not found: {subject_did}")))?;
        if let Some(expected) = expected
            && acl.role != *expected
        {
            return Err(RemintError::StateMismatch(acl.role));
        }
        let now = crate::auth::session::now_epoch();
        let mut next = acl.clone();
        next.role = new_role.clone();
        if crate::acl::ops::expressible_in_v0_1(&acl) {
            next.admin = new_role.implied_authority();
        }

        if crate::acl::admin_consent::is_live_role_assigner(&acl, now)
            && !crate::acl::admin_consent::is_live_role_assigner(&next, now)
        {
            crate::acl::admin_consent::check_attrition(state, subject_did)
                .await
                .map_err(|e| match e {
                    e @ AppError::Conflict(_) => RemintError::LastRoleAssigner(e),
                    e => RemintError::App(e),
                })?;
        }

        if crate::acl::replace_acl_entry_if_unchanged(&state.acl_ks, bytes, &next, None).await? {
            break acl.role;
        }
        if !retry.another() {
            return Err(retry.exhausted(subject_did).into());
        }
    };

    // Re-mint the role VAC at the new role + repoint the member — only where
    // there *is* a member. An ACL-only subject has no role assertion to
    // re-issue (see `RemintOutcome::role_vac`).
    let role_vac = match get_member(&state.members_ks, subject_did).await? {
        Some(_) => {
            let role_vac = issue_role_vec(state, subject_did, new_role).await?;
            let role_vac_value = serde_json::to_value(&role_vac)
                .map_err(|e| AppError::Internal(format!("serialise role VAC: {e}")))?;
            // The grant is untouched by a role change, so the member's
            // acknowledgement of it still stands — only the VAC is repointed.
            crate::members::storage::edit_member(&state.members_ks, subject_did, |m| {
                m.record_role_vec(role_vac_value);
                true
            })
            .await?;
            Some(role_vac)
        }
        None => None,
    };

    Ok(RemintOutcome {
        previous_role,
        role_vac,
    })
}

/// Mint a role VAC at `role` for `subject_did`. Used by role-change to
/// re-issue the role assertion; the VMC + status list are untouched.
async fn issue_role_vec(
    state: &AppState,
    subject_did: &str,
    role: VtcRole,
) -> Result<VerifiableCredential, AppError> {
    state.credential_signer.as_ref().ok_or_else(|| {
        AppError::Internal(
            "credential signer not initialised — cannot re-mint role VAC (run setup first)".into(),
        )
    })?;
    let issuer = crate::credentials::Issuer::of(state).await?;
    let vac_id = format!("urn:uuid:{}", Uuid::new_v4());
    build_role_vac(
        &issuer,
        RoleVacParams::new(subject_did, role).with_id(vac_id),
    )
    .await
}

/// Parse the plan's disposition string into a concrete
/// [`Disposition`]. An absent or unrecognized disposition (and
/// `policydefault`) falls back to [`Disposition::Tombstone`] — the
/// safe middle ground. The caller's decide stage is expected to have
/// already resolved `PolicyDefault` against the policy; this is the
/// final, never-`PolicyDefault` value the effect applies.
fn parse_disposition(disposition: Option<&str>) -> Disposition {
    match disposition {
        Some("purge") => Disposition::Purge,
        Some("historical") => Disposition::Historical,
        // tombstone / policydefault / unknown / absent → tombstone.
        _ => Disposition::Tombstone,
    }
}

/// Remove a member: enforce the no-last-admin invariant, delete the
/// ACL row, apply the disposition to the Member row, and best-effort
/// flip the revocation bit.
///
/// The whole no-last-admin check + ACL delete runs under
/// [`LAST_ADMIN_LOCK`] so concurrent departures can't both pass the
/// "still has an admin" check and both delete. The invariant is
/// host-enforced here (pipeline §5: a policy can never authorize
/// leaving zero admins) — on violation nothing is written and a
/// [`AppError::Conflict`] surfaces (→ 409).
async fn depart(
    state: &AppState,
    subject_did: &str,
    disposition: Disposition,
    actor_did: &str,
) -> Result<DepartOutcome, AppError> {
    let _guard = LAST_ADMIN_LOCK.lock().await;

    let acl = get_acl_entry(&state.acl_ks, subject_did).await?;
    crate::acl::move_finish::carry_before_departure(state, subject_did).await?;
    let member = get_member(&state.members_ks, subject_did).await?;

    // Nothing left to remove, re-read under the lock. The callers check this
    // too, but before the lock and with awaits in between, so two removals of
    // one member could both pass it and both run the departure — a second
    // removal audited and a second notice pushed (VTI-B125, OBS-02). Departures
    // serialise here, so the later one finds the first's result and stops.
    // A purge still has a tombstone or historical row to erase; every other
    // disposition needs a live one, or an ACL entry.
    let nothing_left = acl.is_none()
        && match disposition {
            Disposition::Purge => member.is_none(),
            _ => member.as_ref().is_none_or(Member::is_removed),
        };
    if nothing_left {
        return Err(AppError::NotFound(format!(
            "member not found: {subject_did}"
        )));
    }

    // Attrition — checked before any write so a refusal leaves the community
    // untouched: removing a holder of `vtc.roles.assign` must not leave nobody
    // able to grant or consent to authority (VTI-APV-009).
    if let Some(acl) = acl.as_ref()
        && crate::acl::admin_consent::is_live_role_assigner(acl, crate::auth::session::now_epoch())
    {
        crate::acl::admin_consent::check_attrition(state, subject_did).await?;
    }

    // Capture the revocation slot before the disposition path mutates
    // (purge deletes the row) or clears it.
    let slot = member.as_ref().and_then(|m| m.status_list_index);

    // Before anything else, their external card stops being served and its
    // registry pointer goes (VTI-DIR-120): what a third party copies while it
    // is public cannot be recalled.
    if let Some(entry_id) =
        crate::directory::cards::entry_of(state.directory.ks(), subject_did).await?
    {
        crate::directory::external::withdraw(
            state,
            &entry_id,
            crate::directory::external::Withdrawal::Departure,
        )
        .await?;
    }

    // The entry is removed as the attrition check above read it: changed
    // meanwhile, it is read again and checked again before it goes. A
    // departure removes whatever the subject holds, so it keeps trying past a
    // stream of other writes ([`AclWriteRetry::privilege_reducing`]).
    // Nothing stored when checked: read again, so an entry written since is
    // removed only after the same attrition check, never past it.
    let mut current = acl;
    if current.is_none() {
        current = get_acl_entry(&state.acl_ks, subject_did).await?;
        if let Some(acl) = current.as_ref()
            && crate::acl::admin_consent::is_live_role_assigner(
                acl,
                crate::auth::session::now_epoch(),
            )
        {
            crate::acl::admin_consent::check_attrition(state, subject_did).await?;
        }
    }
    if current.is_some() {
        let mut retry = crate::acl::AclWriteRetry::privilege_reducing();
        while let Some(read) = current.as_ref() {
            // A departure (VTI-ACL-074): what the entry wrote — entries,
            // appointments, group bindings — is suspended in the batch that
            // removes it; a member's removal states no adopter (VTI-ACL-075).
            if let Some(bytes) = crate::acl::bytes_if_still(&state.acl_ks, read).await?
                && crate::acl::departure::depart(
                    state,
                    crate::acl::departure::Departure::new(
                        subject_did,
                        bytes,
                        crate::acl::departure::DepartureKind::Removal,
                        actor_did,
                    ),
                )
                .await?
                .is_some()
            {
                break;
            }
            if !retry.another() {
                return Err(retry.exhausted(subject_did));
            }
            current = get_acl_entry(&state.acl_ks, subject_did).await?;
            if let Some(acl) = current.as_ref()
                && crate::acl::admin_consent::is_live_role_assigner(
                    acl,
                    crate::auth::session::now_epoch(),
                )
            {
                crate::acl::admin_consent::check_attrition(state, subject_did).await?;
            }
        }
    } else {
        // Still nothing stored: clears any stale index row.
        delete_acl_entry(&state.acl_ks, subject_did).await?;
    }
    // They leave the rooms the community owns too (`vtc/rooms/community/members/add` item
    // 6). Recorded now, durably, and driven by `rooms::departures` — never waiting on the
    // community's VTA. Here, before the member row changes, so a crash between the two
    // leaves an entry gone and a row in place, which the departure reconciler reads as a
    // departure.
    crate::rooms::departures::on_departure(
        state,
        subject_did,
        if actor_did == subject_did {
            crate::rooms::community::DepartureCause::Left
        } else {
            crate::rooms::community::DepartureCause::Removed
        },
    )
    .await?;
    // The departed member's own grants go to review (vtc-admin-roles.md §6.3).
    crate::acl::delegation::clear(state, subject_did).await?;
    crate::acl::delegation::on_granter_changed(state, subject_did, None).await?;

    match (disposition, member) {
        (Disposition::Purge, existed) => {
            // Under the members edit lock: a writer that read the row before
            // the delete must not write it back after.
            {
                let _edit = crate::members::storage::edit_lock().await;
                delete_member(&state.members_ks, subject_did).await?;
                crate::members::moves::forget(&state.members_ks, subject_did).await?;
            }
            // Free any personhood pseudonym this member held. Purge is the
            // *only* departure that does — tombstone and historical keep the
            // member row, and the person is still here. Releasing on those
            // would let one-membership-per-person be defeated by leaving and
            // rejoining under a fresh DID.
            //
            // Best-effort, deliberately: the member row is already gone, and
            // failing the purge over a stale uniqueness claim would leave the
            // community in a worse state than a claim nobody can spend. The
            // operator can re-run it.
            match crate::members::pseudonym::release_for_member(&state.members_ks, subject_did)
                .await
            {
                Ok(0) => {}
                Ok(freed) => {
                    tracing::info!(
                        subject = %subject_did,
                        freed,
                        "released personhood pseudonym claims on purge"
                    );
                }
                Err(e) => tracing::warn!(
                    subject = %subject_did,
                    error = %e,
                    "could not release personhood pseudonym claims — this person may be \
                     refused if they rejoin"
                ),
            }
            // Only a purge removes the row; tombstone/historical keep it, so
            // they leave `list_members().len()` (and the cache) unchanged. Guard
            // on prior existence so a purge of an already-absent member doesn't
            // under-count.
            if existed.is_some() {
                state.member_count_dec();
            }
        }
        (Disposition::Tombstone, Some(_)) => {
            crate::members::storage::edit_member(&state.members_ks, subject_did, |m| {
                m.tombstone();
                true
            })
            .await?;
        }
        (Disposition::Historical, Some(_)) => {
            crate::members::storage::edit_member(&state.members_ks, subject_did, |m| {
                m.mark_historical();
                true
            })
            .await?;
        }
        // No Member row — Tombstone/Historical are trivially satisfied.
        (Disposition::Tombstone | Disposition::Historical, None) => {}
        (Disposition::PolicyDefault, _) => {
            // parse_disposition never yields PolicyDefault; this arm
            // exists only to keep the match total.
            unreachable!("disposition must be concrete before depart");
        }
    }

    // Their directory card follows the disposition (VTI-DIR-121): erased with
    // a purge or a tombstone, kept with a historical record — and, kept, never
    // read again by anyone but an administrator, because the member is no
    // longer active (VTI-DIR-111). Its external card was withdrawn first, above
    // (VTI-DIR-120).
    // Administrators' notes follow it too: a purge erases them, and anything
    // else keeps them for the directory's retention period (VTI-DIR-121).
    if let Some(entry_id) =
        crate::directory::cards::entry_of(state.directory.ks(), subject_did).await?
    {
        // Every group membership ends, so its credentials stop renewing, and
        // every pending request to join is withdrawn.
        crate::groups::on_departure(state.directory.ks(), &entry_id).await?;
        // Their ideas still proposed are withdrawn; an erasure removes what they wrote
        // that no election carries (VTI-BRD-060).
        crate::boards::on_departure(state, &entry_id, disposition == Disposition::Purge).await?;
        // Their open badge offers are withdrawn and their wall preferences go; the awards
        // they gave stand by reference, and a purge erases the notes they wrote
        // (VTI-BDG-090).
        crate::badges::on_departure(&state.badges_ks, &entry_id).await?;
        // Their registrations still in play are removed, freeing places for the waitlist;
        // a purge erases their answers (VTI-EVT-039, VTI-EVT-090).
        crate::community_events::on_departure(state, &entry_id, disposition == Disposition::Purge)
            .await?;
        // Their booking pages go, cancelling what was booked on them and has not started
        // (VTI-BKG-003).
        crate::booking::on_departure(state, &entry_id).await?;
        // A badge credential they may show outside is revoked in the community's status
        // set (VTI-BDG-063); an inside-only one lapses with its renewal.
        crate::badges::credential::revoke_departed(state, &entry_id).await?;
        if disposition == Disposition::Purge {
            crate::badges::erase_notes_by(&state.badges_ks, &entry_id).await?;
        }
        crate::directory::notes::on_departure(
            state.directory.ks(),
            &entry_id,
            disposition == Disposition::Purge,
            state.directory.settings().retention_days,
            std::time::SystemTime::now(),
        )
        .await?;
    }
    crate::directory::cards::on_departure(
        state.directory.ks(),
        subject_did,
        match disposition {
            Disposition::Historical => crate::directory::cards::Departure::Keep,
            _ => crate::directory::cards::Departure::Erase,
        },
    )
    .await?;

    // Revoke the member's credentials by flipping the revocation bit.
    // Best-effort: the ACL + Member rows are already gone, so a flip
    // failure is logged, not unwound — the caller can re-flip.
    let revoked_slot = match slot {
        Some(slot) => match flip_revocation(state, slot).await {
            Ok(()) => Some(slot),
            Err(e) => {
                warn!(
                    error = %e,
                    slot,
                    target = subject_did,
                    "failed to flip revocation bit on departure — ACL/Member already \
                     removed; operator must reflip manually"
                );
                None
            }
        },
        None => None,
    };

    // A departed member is no vetter. Eligibility already requires a current
    // member, but a grant left live would count again if this DID rejoined.
    let revoked_grants =
        crate::vetting::vetters::revoke_on_departure(state, actor_did, subject_did).await;

    Ok(DepartOutcome {
        disposition,
        revoked_slot,
        revoked_grants,
    })
}

/// Flip the revocation bit at `slot` to `revoked`. Raw write, no
/// audit — the caller emits the `StatusListFlipped` event from the
/// returned [`DepartOutcome`].
async fn flip_revocation(state: &AppState, slot: u32) -> Result<(), AppError> {
    // Locked RMW: the flip must not be clobbered by a concurrent
    // allocate/flip on the same row (P0.1).
    status_list::with_locked(&state.status_lists_ks, StatusPurpose::Revocation, |row| {
        status_list::flip(row, slot, true)
            .map_err(|e| AppError::Internal(format!("flip revocation slot {slot}: {e}")))
    })
    .await
}

/// Pull the top-level `id` field off a signed VC. The upstream
/// `VerifiableCredential` type doesn't expose it directly — issuance
/// splices it onto the wire form via JSON, so reading it back requires
/// a JSON round-trip. Shared with the approve route's audit helper.
pub(crate) fn top_level_id(vc: &VerifiableCredential) -> Option<String> {
    serde_json::to_value(vc)
        .ok()
        .as_ref()
        .and_then(crate::members::top_level_id)
}
