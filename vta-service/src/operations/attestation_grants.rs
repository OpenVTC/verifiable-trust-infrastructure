//! The rules for DID-qualified `sign-attestation` grants (VTI-ACL-111,
//! VTI-ACL-112, Appendix C.2) that the write paths (`acl`, `acl_v0_3`) and the
//! use path (`did_attest`) share, so a grant a write accepts is judged at use
//! by the same test.
//!
//! - **Who may hold one** (VTI-ACL-111): an `initiator` or `application` entry,
//!   never `reader`, `monitor` or `administrator`
//!   ([`require_grants_admitted`]).
//! - **Its writer is an entry** (VTI-ACL-112): a grant names the writing entry
//!   by [`AclEntry::entry_id`], which a rotation carries and a hand-off rollover
//!   hands to its successor, and never by subject. At each use the writing entry
//!   is found again ([`writing_entry`]) and must still hold `sign-attestation`
//!   for the identity ([`holds_sign_attestation`]), within every hand-off bound
//!   its line passed through. An entry that expired or was removed is never
//!   found again: a renewed entry and a re-enrolled subject carry new ids.
//! - **A rewrite of the grantee's entry by another party** (VTI-ACL-053, 112)
//!   is refused unless that party holds the capability for every identity the
//!   resulting entry's grants name ([`require_rewriter_holds_every_grant`]),
//!   except a write that only removes grants and a revocation.

use vti_common::acl::{AclEntry, AttestationGrant, Capability, HandOffBound, Role};
use vti_common::auth::extractor::AuthClaims;
use vti_common::error::AppError;

use crate::store::KeyspaceHandle;

/// Whether `role`'s ceiling admits a DID-qualified `sign-attestation` grant
/// (Appendix C.2, VTI-ACL-111): `initiator` and `application`, each only by a
/// grant qualified by one identity's DID. `administrator` implies the
/// capability and carries no grant; `reader` and `monitor` cannot hold it.
pub fn role_admits_grant(role: &Role) -> bool {
    matches!(role, Role::Initiator | Role::Application)
}

/// Refuse an entry of `role` carrying `grants` when its role does not admit
/// them (VTI-ACL-031, VTI-ACL-111) — at creation, update and change of role
/// alike. A change between `initiator` and `application` keeps them; a write
/// that changes the role and removes the grants together leaves none, and
/// passes.
pub fn require_grants_admitted(role: &Role, grants: &[AttestationGrant]) -> Result<(), AppError> {
    if grants.is_empty() || role_admits_grant(role) {
        return Ok(());
    }
    Err(AppError::Validation(format!(
        "a {role} entry cannot hold a sign-attestation grant qualified by an identity's DID: \
         only an initiator or application entry holds one (Appendix C.2, VTI-ACL-031, \
         VTI-ACL-111). An administrator holds sign-attestation by its role, within its act \
         scope"
    )))
}

/// Whether the stored entry `entry` holds `sign-attestation` for an identity
/// now, as a grant's writer must (VTI-ACL-112): live, `administrator`, holding
/// the capability in its effective set, and with an act scope reaching the
/// identity's context — or, for the VTA's own identity, unrestricted act
/// authority (Appendix C.2). An identity recorded in no context is reached by
/// unrestricted act authority alone.
///
/// Every hand-off bound the entry's line rolled over through (VTI-ACL-055)
/// must pass the same test, so a successor never confers more than the
/// authority recorded with the marker.
///
/// Only an administrator writes a grant, which is stricter than Appendix C.2
/// and VTI-ACL-112 (they ask only that the writer hold the capability). An
/// `initiator` entry can create entries (`require_manage`) and may now hold a
/// grant of its own, so without this test a community's service process could
/// hand its own seal to an `application` entry of its making — a re-delegation
/// VTI-ACL-053 and VTI-ACL-073 do not ask a node to admit, and that this node
/// refuses. A successor or writer reduced to a non-administrative role no
/// longer counts as a writer either.
pub fn holds_sign_attestation(
    entry: &AclEntry,
    own: bool,
    identity_context: Option<&str>,
    now: u64,
) -> bool {
    holds_by_role(entry, own, identity_context, now)
        && entry
            .handoff_bounds
            .iter()
            .all(|b| bound_holds(b, own, identity_context, now))
}

fn holds_by_role(entry: &AclEntry, own: bool, identity_context: Option<&str>, now: u64) -> bool {
    if entry.is_expired(now)
        || entry.role != Role::Admin
        || !crate::acl::entry_has_capability(entry, Capability::SignAttestation)
    {
        return false;
    }
    let scope = entry.act_scope();
    match (own, identity_context) {
        (true, _) | (false, None) => scope.is_unrestricted(),
        (false, Some(context)) => scope.covers(context),
    }
}

/// The authority recorded with a hand-off marker, judged as an entry.
fn bound_holds(bound: &HandOffBound, own: bool, identity_context: Option<&str>, now: u64) -> bool {
    let as_entry = AclEntry::new("did:key:handoff-bound", bound.role.clone(), "handoff")
        .with_contexts(bound.allowed_contexts.clone())
        .with_capabilities(bound.capabilities.clone())
        .with_expires_at(bound.expires_at);
    holds_by_role(&as_entry, own, identity_context, now)
}

/// The entry that wrote `grant`, as it stands now (VTI-ACL-112), or `None`
/// when it has none: a grant with no writing entry, or one whose writing entry
/// is no longer stored — removed, or renewed after it expired. Looked up under
/// the subject that wrote it first and, when that entry has since rotated or
/// rolled over, by its entry id. Two stored entries with one id (only an
/// offline write can make them) are refused, never guessed between.
///
/// Not cached: a writer that rotated away costs one scan of the ACL per use.
/// An index by entry id would have to be kept in step with every write and
/// every offline edit, and a stale one would honour a removed writer; the
/// scan is bounded by the ACL's size, and the common case (a writer still
/// under the subject that wrote it) is a single read.
pub async fn writing_entry(
    acl_ks: &KeyspaceHandle,
    grant: &AttestationGrant,
) -> Result<Option<AclEntry>, AppError> {
    let Some(id) = grant.writer_entry.as_deref() else {
        return Ok(None);
    };
    if let Some(entry) = crate::acl::get_acl_entry(acl_ks, &grant.granted_by).await?
        && entry.entry_id.as_deref() == Some(id)
    {
        return Ok(Some(entry));
    }
    let mut found = crate::acl::list_acl_entries(acl_ks)
        .await?
        .into_iter()
        .filter(|e| e.entry_id.as_deref() == Some(id));
    match (found.next(), found.next()) {
        (Some(entry), None) => Ok(Some(entry)),
        (Some(_), Some(_)) => {
            tracing::warn!(
                security_alert = true,
                writer_entry = id,
                "two ACL entries carry one entry id; the sign-attestation grants it wrote are not \
                 honoured (VTI-ACL-112)"
            );
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// Whether a write left the grantee's entry exactly as it was except for
/// grants it removed: VTI-ACL-112 never refuses such a write. At least one
/// grant must actually go: a write that keeps every grant is a restatement,
/// judged like any other rewrite, not a removal.
///
/// The capability narrowing compares by what it confers: a client that restates
/// the role's whole ceiling as a list beside the grants it keeps (as the SDK's
/// `--remove-attestation-grant` does) narrows nothing.
fn only_removes_grants(before: &AclEntry, after: &AclEntry) -> bool {
    if after.attestation_grants.len() >= before.attestation_grants.len()
        || !after
            .attestation_grants
            .iter()
            .all(|g| before.attestation_grants.contains(g))
    {
        return false;
    }
    same_but_grants(before, after)
}

/// Whether `after` differs from `before` in nothing but its grants (and the
/// row version), the capability narrowing compared by what it confers.
fn same_but_grants(before: &AclEntry, after: &AclEntry) -> bool {
    let conferred = |e: &AclEntry| {
        let mut caps = crate::acl::effective_capabilities(&e.role, &e.capabilities);
        caps.sort_by_key(|c| format!("{c:?}"));
        caps.dedup();
        caps
    };
    let mut normalised = after.clone();
    normalised.attestation_grants = before.attestation_grants.clone();
    normalised.version = before.version;
    normalised.capabilities = conferred(after);
    let mut was = before.clone();
    was.capabilities = conferred(before);
    match (
        serde_json::to_value(&normalised),
        serde_json::to_value(&was),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// What kind of write of an entry this is, for VTI-ACL-112's exemptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryWrite {
    /// An update or change of role.
    Rewrite,
    /// An `acl/revoke` narrowing: never refused for the grants it keeps.
    Revocation,
}

/// Refuse a write of the grantee's entry by another party unless that party
/// holds `sign-attestation` for the identity of every grant the resulting
/// entry carries (VTI-ACL-053, VTI-ACL-112), whether the grant is unchanged
/// (it keeps its writer) or stated anew (it takes this party as its writer).
///
/// Never refuses a write that only removes grants, a revocation, or an offline
/// writer's (the local CLI principal is no caller: it holds the store and the
/// seed). `me` is the writing party's stored entry, read with the write.
///
/// Where the write states the entry's grants (`grants_stated`) and is a pure
/// no-op — the same grant set, nothing else changed — a grant it restates that
/// is no longer honoured (no writing entry, or one that no longer holds the
/// capability) is refused, naming the two writes that restore it
/// ([`restate_advice`]): stating it again keeps it as it is, and a silent
/// success would leave the operator believing it restored. Any other write
/// that keeps such a grant, a removal included, lands; its caller reports the
/// kept grant once the write has landed ([`warn_kept_dead_grants`]).
///
/// A refusal names what the operator can do about it. A no-op restatement says
/// that it changes no grant, so there is nothing to remove. A grant for an
/// identity the VTA does not hold is one no administrator can keep, so the
/// advice is to remove it ([`remove_advice`]); only a caller with authority
/// over every context is told so, since to anyone else an identity it cannot
/// see and one that does not exist look the same ([`IdentitySight`]).
#[allow(clippy::too_many_arguments)]
pub async fn require_rewriter_holds_every_grant(
    writer: Option<&crate::operations::acl_v0_3::AttestationGrantWriter<'_>>,
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    me: &AclEntry,
    before: &AclEntry,
    after: &AclEntry,
    kind: EntryWrite,
    grants_stated: bool,
) -> Result<(), AppError> {
    if after.attestation_grants.is_empty()
        || kind == EntryWrite::Revocation
        || auth.is_local_cli_principal()
    {
        return Ok(());
    }
    // A write that states exactly the grants the entry carries and changes
    // nothing else is the one a silent success would mislead: it is refused
    // when a grant it restates is not honoured.
    let no_op = same_grant_set(before, after) && same_but_grants(before, after);
    if grants_stated
        && no_op
        && let Some(writer) = writer
    {
        require_no_silent_restatement(writer, acl_ks, auth, before, after).await?;
    }
    // A removal is never refused (VTI-ACL-112), whatever the grants it keeps.
    if only_removes_grants(before, after) {
        return Ok(());
    }
    let Some(writer) = writer else {
        return Err(AppError::Forbidden(format!(
            "{} carries sign-attestation grants, and this path cannot judge whether you hold the \
             capability for their identities (VTI-ACL-053, VTI-ACL-112); write it with \
             acl/update/0.3 or acl/change-role/0.3",
            after.did
        )));
    };
    for grant in &after.attestation_grants {
        if writer.party_holds(auth, me, &grant.did).await? {
            continue;
        }
        if identity_sight(writer, auth, &grant.did).await? == IdentitySight::Gone {
            return Err(identity_gone(before, after, &grant.did));
        }
        if grants_stated && no_op {
            // To a caller that cannot see the identity, whether the grant is
            // honoured is not this VTA's to say — gone and unseen alike — but
            // where to ask is.
            let unknown =
                if grant_standing(acl_ks, writer, auth, grant).await? == GrantStanding::Unknown {
                    format!(
                        " Whether that grant is honoured is not shown to you; an administrator who \
                     can see {} can check, and restore it if it is not.",
                        grant.did
                    )
                } else {
                    String::new()
                };
            return Err(AppError::Forbidden(format!(
                "this write changes no sign-attestation grant on {subject}: it states exactly \
                 the grants the entry carries and changes nothing else, so it removes none and \
                 there is nothing to remove. Restating them is still a write of that entry by \
                 another party, refused because you do not hold sign-attestation for {did} \
                 (VTI-ACL-053, VTI-ACL-112). To remove a grant, leave it out of the write \
                 (`pnm acl update {subject} --remove-attestation-grant <did>`, naming a grant \
                 the entry carries); to keep the grants as they are, no write is needed.\
                 {unknown} {marker}",
                subject = after.did,
                did = grant.did,
                marker = vta_sdk::acl::ATTESTATION_GRANT_FIX_NAMED,
            )));
        }
        return Err(AppError::Forbidden(format!(
            "{} carries a sign-attestation grant for {}, and a write of that entry by another \
             party is refused unless it holds sign-attestation for every identity the \
             entry's grants name (VTI-ACL-053, VTI-ACL-112). Remove the grant in this write, \
             or ask an administrator who holds the capability for {} to make it",
            after.did, grant.did, grant.did
        )));
    }
    Ok(())
}

/// What the VTA tells `auth` of the identity a grant names.
///
/// [`crate::operations::dids::get`] answers `None` both for an identity the
/// VTA does not hold and for one outside the caller's act scope. Only a caller
/// whose act scope is unrestricted sees every identity, so only to it does
/// `None` mean the identity is gone; to any other caller it stays
/// [`IdentitySight::Unseen`], and nothing it is told tells the two apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentitySight {
    /// The VTA's own identity.
    Own,
    /// An identity the caller sees, recorded in this context (`None`: in no
    /// context).
    Seen(Option<String>),
    /// No identity by this DID is held by the VTA, whose build has an engine
    /// for the DID's method. Only ever answered to a caller with authority
    /// over every context.
    Gone,
    /// The caller cannot see the identity, whether or not the VTA holds it.
    Unseen,
}

/// [`IdentitySight`] of `did`, as `auth` may be told it.
pub async fn identity_sight(
    writer: &crate::operations::acl_v0_3::AttestationGrantWriter<'_>,
    auth: &AuthClaims,
    did: &str,
) -> Result<IdentitySight, AppError> {
    if writer.own_dids.iter().any(|o| o == did) {
        return Ok(IdentitySight::Own);
    }
    // Out of the caller's sight, however the engine says so, is unknown here,
    // never "not honoured" and never "gone"; absence is "gone" only to a
    // caller from whom nothing the VTA holds is out of sight.
    match crate::operations::dids::get(writer.stores, auth, did).await {
        Ok(Some(summary)) => Ok(IdentitySight::Seen(summary.context_id)),
        // A DID of a method this build has no engine for is not one the VTA
        // can say it does not hold (`did:webs` on a build without `webs`):
        // unknown, never gone.
        Ok(None) | Err(AppError::NotFound(_))
            if auth.is_super_admin() && crate::operations::dids::for_did(did).is_some() =>
        {
            Ok(IdentitySight::Gone)
        }
        Ok(None) | Err(AppError::Forbidden(_)) | Err(AppError::NotFound(_)) => {
            Ok(IdentitySight::Unseen)
        }
        Err(e) => Err(e),
    }
}

/// The refusal of a write that leaves `after` carrying a grant for `did`, an
/// identity the VTA does not hold: no one holds `sign-attestation` for it, so
/// no one can keep the grant (VTI-ACL-112), and the advice is to remove it —
/// a write that only removes grants is never refused. Only for a caller
/// [`identity_sight`] told the identity is gone.
fn identity_gone(before: &AclEntry, after: &AclEntry, did: &str) -> AppError {
    let fix = if before.attestation_grant_for(did).is_some() {
        format!(
            "Remove it; a write that only removes grants is never refused: {}",
            remove_advice(&after.did, did)
        )
    } else {
        "Leave it out of this write".to_string()
    };
    AppError::Forbidden(format!(
        "{} would carry a sign-attestation grant for {did}, an identity this VTA does not hold \
         (its record is deleted, or it was never created here). No administrator holds \
         sign-attestation for it, so the grant can never be honoured and no write can keep it \
         (VTI-ACL-053, VTI-ACL-112). {fix}. {marker}",
        after.did,
        marker = vta_sdk::acl::ATTESTATION_GRANT_FIX_NAMED,
    ))
}

/// The command that removes `did`'s grant from `subject`'s entry: a write
/// that only removes grants, which VTI-ACL-112 never refuses.
pub fn remove_advice(subject: &str, did: &str) -> String {
    format!("`pnm acl update {subject} --remove-attestation-grant {did}`")
}

/// Log each grant `after` keeps unchanged from `before` that is not honoured
/// (VTI-ACL-112), with the writes that restore it — or, for a caller told the
/// identity is gone, the one that removes it. Called by a write once it has
/// landed, and once per write, never from inside its compare-and-swap loop: a
/// write that is refused, or an attempt that lost a race, keeps nothing.
/// Judged under the same exemptions as [`require_rewriter_holds_every_grant`]
/// (a write that stated grants, not a revocation, not the offline principal).
/// Best effort: a failed or unknown judgement is skipped, and nothing here
/// refuses. Returns the identities it reported.
#[allow(clippy::too_many_arguments)]
pub async fn warn_kept_dead_grants(
    writer: Option<&crate::operations::acl_v0_3::AttestationGrantWriter<'_>>,
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    before: &AclEntry,
    after: &AclEntry,
    kind: EntryWrite,
    grants_stated: bool,
) -> Vec<String> {
    let mut reported = Vec::new();
    let Some(writer) = writer else {
        return reported;
    };
    if !grants_stated || kind == EntryWrite::Revocation || auth.is_local_cli_principal() {
        return reported;
    }
    for grant in &after.attestation_grants {
        if !before.attestation_grants.contains(grant) {
            continue;
        }
        let advice = match grant_standing(acl_ks, writer, auth, grant).await {
            Ok(GrantStanding::NotHonoured) => restate_advice(&after.did, &grant.did),
            Ok(GrantStanding::IdentityGone) => format!(
                "This VTA holds no identity {}, so no write restores it; remove it: {}",
                grant.did,
                remove_advice(&after.did, &grant.did)
            ),
            _ => continue,
        };
        tracing::warn!(
            subject = %after.did,
            identity = %grant.did,
            "write keeps a sign-attestation grant that is not honoured (VTI-ACL-112). {advice}"
        );
        reported.push(grant.did.clone());
    }
    reported
}

/// Whether `before` and `after` carry grants for exactly the same identities,
/// as many of them.
fn same_grant_set(before: &AclEntry, after: &AclEntry) -> bool {
    before.attestation_grants.len() == after.attestation_grants.len()
        && after
            .attestation_grants
            .iter()
            .all(|g| before.attestation_grant_for(&g.did).is_some())
}

/// A write that restates exactly the entry's grants and changes nothing else
/// restores nothing: a grant the entry already carries keeps its writer
/// (VTI-ACL-112). Where one of them is not honoured the write is refused,
/// naming the two writes that do restore it, rather than succeeding silently —
/// or, where the caller is told the identity is gone, the write that removes
/// it. A grant whose identity the caller cannot see is not judged here.
async fn require_no_silent_restatement(
    writer: &crate::operations::acl_v0_3::AttestationGrantWriter<'_>,
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    before: &AclEntry,
    after: &AclEntry,
) -> Result<(), AppError> {
    for grant in &after.attestation_grants {
        match grant_standing(acl_ks, writer, auth, grant).await? {
            GrantStanding::NotHonoured => {
                return Err(AppError::Forbidden(format!(
                    "{} already carries a sign-attestation grant for {}, and it is not honoured: \
                     the entry that wrote it is gone or no longer holds sign-attestation for it \
                     (VTI-ACL-112). {} {}",
                    after.did,
                    grant.did,
                    restate_advice(&after.did, &grant.did),
                    vta_sdk::acl::ATTESTATION_GRANT_FIX_NAMED,
                )));
            }
            GrantStanding::IdentityGone => return Err(identity_gone(before, after, &grant.did)),
            GrantStanding::Honoured | GrantStanding::Unknown => {}
        }
    }
    Ok(())
}

/// A grant's standing now, as `auth` may be told it (VTI-ACL-112).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantStanding {
    /// Its writing entry is found and holds `sign-attestation` for the identity.
    Honoured,
    /// Its writing entry is gone or no longer holds the capability.
    NotHonoured,
    /// The VTA holds no such identity: answered only to a caller with
    /// authority over every context ([`IdentitySight::Gone`]).
    IdentityGone,
    /// The caller cannot see the identity.
    Unknown,
}

async fn grant_standing(
    acl_ks: &KeyspaceHandle,
    writer: &crate::operations::acl_v0_3::AttestationGrantWriter<'_>,
    auth: &AuthClaims,
    grant: &AttestationGrant,
) -> Result<GrantStanding, AppError> {
    let (own, context) = match identity_sight(writer, auth, &grant.did).await? {
        IdentitySight::Own => (true, None),
        IdentitySight::Seen(context) => (false, context),
        IdentitySight::Gone => return Ok(GrantStanding::IdentityGone),
        IdentitySight::Unseen => return Ok(GrantStanding::Unknown),
    };
    let Some(w) = writing_entry(acl_ks, grant).await? else {
        return Ok(GrantStanding::NotHonoured);
    };
    let now = crate::auth::session::now_epoch();
    Ok(
        if holds_sign_attestation(&w, own, context.as_deref(), now) {
            GrantStanding::Honoured
        } else {
            GrantStanding::NotHonoured
        },
    )
}

/// Whether `grant` is honoured now: its writing entry is found and holds
/// `sign-attestation` for the identity (VTI-ACL-112). `None` when the
/// identity is not the VTA's own and `auth` cannot see it, so its context is
/// unknown here: callers never refuse on that. A grant for an identity the
/// VTA does not hold is never honoured; that is `Some(false)` only to a caller
/// with authority over every context, and `None` to any other.
pub async fn grant_is_honoured(
    acl_ks: &KeyspaceHandle,
    writer: &crate::operations::acl_v0_3::AttestationGrantWriter<'_>,
    auth: &AuthClaims,
    grant: &AttestationGrant,
) -> Result<Option<bool>, AppError> {
    Ok(match grant_standing(acl_ks, writer, auth, grant).await? {
        GrantStanding::Honoured => Some(true),
        GrantStanding::NotHonoured | GrantStanding::IdentityGone => Some(false),
        GrantStanding::Unknown => None,
    })
}

/// How to restore a grant that is not honoured (VTI-ACL-112): a grant for an
/// identity the entry already carries is unchanged by a write that states it,
/// so it is removed in one write and stated anew in the next, by an
/// administrator who holds `sign-attestation` for the identity.
pub fn restate_advice(subject: &str, did: &str) -> String {
    format!(
        "Stating it again keeps it unchanged; an administrator who holds sign-attestation for \
         {did} restores it in two writes (acl/update/0.3 without the grant, then with it): \
         `pnm acl update {subject} --remove-attestation-grant {did}`, then `pnm acl update \
         {subject} --attestation-grant {did}` (naming every other grant the entry keeps)"
    )
}

/// The grants a write stating `stated` leaves on the entry as read now
/// (`before`), judged inside the write's compare-and-swap so a concurrent
/// change is never undone (VTI-ACL-112): a grant for an identity `before`
/// carries is **unchanged** and keeps its writer as stored now; one for an
/// identity it does not carry is **stated anew** and takes this write's party,
/// `me`, as its writer — even where `stated` was prepared from an older read
/// that still carried it. A party with no stored entry (the local CLI) writes
/// grants with no writing entry, never honoured. An identity stated twice is
/// kept once, so a repeated grant can never pass for one the write keeps.
pub fn reconcile_stated_grants(
    stated: Vec<AttestationGrant>,
    before: &AclEntry,
    me: &AclEntry,
    auth: &AuthClaims,
) -> Vec<AttestationGrant> {
    let mut seen = std::collections::BTreeSet::new();
    stated
        .into_iter()
        .filter(|g| seen.insert(g.did.clone()))
        .map(|g| match before.attestation_grant_for(&g.did) {
            Some(held) => held.clone(),
            None if auth.is_local_cli_principal() => {
                AttestationGrant::new(g.did.clone(), auth.did.clone())
            }
            None => AttestationGrant::written_by_entry(g.did.clone(), me),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000;

    fn admin(contexts: &[&str]) -> AclEntry {
        AclEntry::new("did:key:zWriter", Role::Admin, "did:key:zSetup")
            .with_contexts(contexts.iter().map(|c| c.to_string()).collect())
    }

    /// VTI-ACL-111, Appendix C.2: initiator and application admit a grant;
    /// reader, monitor and administrator do not.
    #[test]
    fn vti_acl_111_initiator_and_application_admit_a_grant() {
        let grants = vec![AttestationGrant::new("did:webvh:Qm:a.example", "did:key:z")];
        for role in [Role::Initiator, Role::Application] {
            assert!(require_grants_admitted(&role, &grants).is_ok(), "{role}");
        }
        for role in [Role::Reader, Role::Monitor, Role::Admin] {
            assert!(require_grants_admitted(&role, &grants).is_err(), "{role}");
            // With the grants removed in the same write, the role is no bar.
            assert!(require_grants_admitted(&role, &[]).is_ok(), "{role}");
        }
    }

    /// VTI-ACL-112: the writer test — live, administrator, holding the
    /// capability, reaching the identity's context; unrestricted for the VTA's
    /// own identity or an identity in no context.
    #[test]
    fn vti_acl_112_a_writer_holds_only_while_it_reaches_the_identity() {
        let scoped = admin(&["vtc"]);
        assert!(holds_sign_attestation(&scoped, false, Some("vtc"), NOW));
        assert!(holds_sign_attestation(
            &scoped,
            false,
            Some("vtc/child"),
            NOW
        ));
        assert!(!holds_sign_attestation(&scoped, false, Some("other"), NOW));
        assert!(!holds_sign_attestation(&scoped, true, Some("vtc"), NOW));
        assert!(!holds_sign_attestation(&scoped, false, None, NOW));

        let root = admin(&[]);
        assert!(holds_sign_attestation(&root, true, None, NOW));
        assert!(holds_sign_attestation(&root, false, None, NOW));

        let expired = admin(&[]).with_expires_at(Some(NOW));
        assert!(!holds_sign_attestation(&expired, true, None, NOW));
        let narrowed = admin(&[]).with_capabilities(vec![Capability::VaultRead]);
        assert!(!holds_sign_attestation(&narrowed, true, None, NOW));
        let mut demoted = admin(&[]);
        demoted.role = Role::Initiator;
        assert!(!holds_sign_attestation(&demoted, false, None, NOW));
    }

    /// VTI-ACL-055, VTI-ACL-112: a rollover successor is bounded by the
    /// authority recorded with the marker, even where its own entry is wider.
    #[test]
    fn vti_acl_112_a_successor_is_bounded_by_the_handoff_marker() {
        let mut successor = admin(&[]);
        successor.handoff_bounds = vec![HandOffBound {
            role: Role::Admin,
            allowed_contexts: vec!["vtc".into()],
            capabilities: Vec::new(),
            approve_scope: Default::default(),
            allowed_keys: None,
            expires_at: None,
        }];
        assert!(holds_sign_attestation(&successor, false, Some("vtc"), NOW));
        assert!(!holds_sign_attestation(
            &successor,
            false,
            Some("other"),
            NOW
        ));
        assert!(!holds_sign_attestation(&successor, true, None, NOW));
        successor.handoff_bounds[0].expires_at = Some(NOW);
        assert!(!holds_sign_attestation(&successor, false, Some("vtc"), NOW));
    }

    /// VTI-ACL-112: a write that only removes grants is never refused; one that
    /// changes anything else, or adds a grant, is judged.
    #[test]
    fn vti_acl_112_only_a_removal_is_exempt() {
        let mut before = AclEntry::new("did:key:zApp", Role::Initiator, "did:key:zSetup");
        before.attestation_grants = vec![
            AttestationGrant::new("did:webvh:Qm:a.example", "did:key:z"),
            AttestationGrant::new("did:webvh:Qm:b.example", "did:key:z"),
        ];
        let mut removed = before.clone();
        removed.attestation_grants.truncate(1);
        removed.version += 1;
        assert!(only_removes_grants(&before, &removed));
        // Keeping every grant removes none: a restatement, not a removal.
        let mut restated_all = before.clone();
        restated_all.version += 1;
        assert!(!only_removes_grants(&before, &restated_all));

        let mut relabelled = removed.clone();
        relabelled.label = Some("x".into());
        assert!(!only_removes_grants(&before, &relabelled));
        let mut role_changed = before.clone();
        role_changed.role = Role::Application;
        assert!(!only_removes_grants(&before, &role_changed));
        let mut added = before.clone();
        added
            .attestation_grants
            .push(AttestationGrant::new("did:webvh:Qm:c.example", "did:key:z"));
        assert!(!only_removes_grants(&before, &added));

        // Restating the role's whole ceiling as a list narrows nothing, so a
        // removal written that way is still only a removal; a real narrowing
        // is not.
        let mut restated = removed.clone();
        restated.capabilities = crate::acl::effective_capabilities(&before.role, &[]);
        assert!(only_removes_grants(&before, &restated));
        let mut narrowed = removed.clone();
        narrowed.capabilities = vec![Capability::VaultRead];
        assert!(!only_removes_grants(&before, &narrowed));
    }

    /// VTI-ACL-112: a stated grant for an identity the row read carries keeps
    /// the row's grant and writer; one for an identity it does not carry —
    /// even one prepared from an older read that still carried it — takes the
    /// writing party.
    #[test]
    fn vti_acl_112_stated_grants_are_reconciled_against_the_row_read() {
        let old_writer = admin(&[]);
        let mut me = AclEntry::new("did:key:zMe", Role::Admin, "did:key:zSetup");
        me.entry_id = Some("me-entry".into());
        let mut row = AclEntry::new("did:key:zApp", Role::Initiator, "did:key:zSetup");
        row.attestation_grants = vec![AttestationGrant::written_by_entry(
            "did:webvh:Qm:a.example",
            &old_writer,
        )];
        let stated = vec![
            AttestationGrant::written_by_entry("did:webvh:Qm:a.example", &old_writer),
            AttestationGrant::written_by_entry("did:webvh:Qm:b.example", &old_writer),
        ];
        let auth = AuthClaims {
            did: me.did.clone(),
            role: Role::Admin,
            ..Default::default()
        };
        let out = reconcile_stated_grants(stated, &row, &me, &auth);
        assert_eq!(out[0], row.attestation_grants[0]);
        assert_eq!(out[1].writer_entry.as_deref(), Some("me-entry"));
        assert_eq!(out[1].granted_by, me.did);
    }

    /// VTI-ACL-112: an identity stated twice is kept once, so `[A, A]` over a
    /// stored `[A, B]` is a removal of B, never the same grant set.
    #[test]
    fn vti_acl_112_a_repeated_grant_is_kept_once() {
        let writer = admin(&[]);
        let me = AclEntry::new("did:key:zMe", Role::Admin, "did:key:zSetup");
        let mut row = AclEntry::new("did:key:zApp", Role::Initiator, "did:key:zSetup");
        row.attestation_grants = vec![
            AttestationGrant::written_by_entry("did:webvh:Qm:a.example", &writer),
            AttestationGrant::written_by_entry("did:webvh:Qm:b.example", &writer),
        ];
        let stated = vec![row.attestation_grants[0].clone(); 2];
        let auth = AuthClaims {
            did: me.did.clone(),
            role: Role::Admin,
            ..Default::default()
        };
        let mut after = row.clone();
        after.attestation_grants = reconcile_stated_grants(stated, &row, &me, &auth);
        assert_eq!(after.attestation_grants.len(), 1);
        assert!(!same_grant_set(&row, &after));
        assert!(only_removes_grants(&row, &after));
    }
}
