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
/// Only an administrator writes a grant: an entry holding the capability by a
/// grant of its own cannot manage the ACL, so it never writes one, and a
/// successor or writer reduced to such a role no longer counts as a writer.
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
/// grants it removed: VTI-ACL-112 never refuses such a write.
fn only_removes_grants(before: &AclEntry, after: &AclEntry) -> bool {
    if !after
        .attestation_grants
        .iter()
        .all(|g| before.attestation_grants.contains(g))
    {
        return false;
    }
    let mut normalised = after.clone();
    normalised.attestation_grants = before.attestation_grants.clone();
    normalised.version = before.version;
    match (
        serde_json::to_value(&normalised),
        serde_json::to_value(before),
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
pub async fn require_rewriter_holds_every_grant(
    writer: Option<&crate::operations::acl_v0_3::AttestationGrantWriter<'_>>,
    auth: &AuthClaims,
    me: &AclEntry,
    before: &AclEntry,
    after: &AclEntry,
    kind: EntryWrite,
) -> Result<(), AppError> {
    if after.attestation_grants.is_empty()
        || kind == EntryWrite::Revocation
        || auth.is_local_cli_principal()
        || only_removes_grants(before, after)
    {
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
        if !writer.party_holds(auth, me, &grant.did).await? {
            return Err(AppError::Forbidden(format!(
                "{} carries a sign-attestation grant for {}, and a write of that entry by another \
                 party is refused unless it holds sign-attestation for every identity the \
                 entry's grants name (VTI-ACL-053, VTI-ACL-112). Remove the grant in this write, \
                 or ask an administrator who holds the capability for {} to make it",
                after.did, grant.did, grant.did
            )));
        }
    }
    Ok(())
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
    }
}
