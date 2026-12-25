//! A service owner's authority over entries (VTI-CTX-039 – VTI-CTX-042).
//!
//! Being a service owner confers, over its **reach** (its service root and
//! every descendant, VTI-CTX-040) and over nothing else: creating, modifying
//! and removing its sub-services' entries (delegations, VTI-CTX-042), and
//! modifying or removing any other entry whose reach lies wholly within its
//! own, where VTI-ACL-050 and VTI-ACL-053 would let an administrator of the
//! service root with the owner's own authority (VTI-CTX-041 item 2). Never the
//! administrator role, `key-export`, an additive capability the writer was not
//! granted, or the service root's own entry (VTI-CTX-041 item 3).
//!
//! Each function here is a rule; `operations::acl` applies them at the write.
//! Whether the caller *stands* as a service owner is decided at every request
//! from the entries ([`service_root_for`], fail closed, VTI-CTX-040 item 3).

use vti_common::acl::service::{DELEGABLE_IN_SERVICE, single_context, strictly_beneath};
use vti_common::acl::{AclEntry, ActScope, ApproveScope, Capability, Role, is_additive};
use vti_common::auth::extractor::AuthClaims;
use vti_common::context_path::is_ancestor_or_self;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::auth::session::now_epoch;

/// The service root the caller stands as the owner of, read from its own
/// stored entry now: `None` for a super-admin (whose authority is wider), the
/// offline CLI principal, a caller with no entry, or one that is not a
/// standing service owner. An entry or writer that cannot be read is an error
/// (fail closed).
pub(crate) async fn service_root_for(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
) -> Result<Option<String>, AppError> {
    if auth.is_super_admin() || auth.is_local_cli_principal() {
        return Ok(None);
    }
    let Some(me) = vti_common::acl::get_acl_entry(acl_ks, &auth.did).await? else {
        return Ok(None);
    };
    vti_common::acl::service::service_root_of(acl_ks, &me, now_epoch()).await
}

/// Whether `entry` has the shape of a sub-service of a service rooted at
/// `root`: act scope exactly one context, a strict descendant of `root`
/// (VTI-CTX-042).
pub(crate) fn is_sub_service_of(root: &str, entry: &AclEntry) -> bool {
    single_context(entry).is_some_and(|c| strictly_beneath(root, c))
}

/// Whether `entry`'s reach lies wholly within a service rooted at `root`
/// (VTI-CTX-041 item 2): every context it acts or approves in is `root` or
/// beneath it, and it names at least one. An unrestricted or approve-all
/// entry, or one naming nothing, is never within a service.
pub(crate) fn within_reach(root: &str, entry: &AclEntry) -> bool {
    let acts = match entry.act_scope() {
        ActScope::Contexts(cs) => cs.iter().all(|c| is_ancestor_or_self(root, c)),
        ActScope::None => true,
        ActScope::All => false,
    };
    let approves = match &entry.approve_scope {
        ApproveScope::None => true,
        ApproveScope::Contexts(cs) => cs.iter().all(|c| is_ancestor_or_self(root, c)),
        ApproveScope::All => false,
    };
    let names_something = !matches!(entry.act_scope(), ActScope::None)
        || !matches!(entry.approve_scope, ApproveScope::None);
    acts && approves && names_something
}

/// The role a service owner may give an entry it writes: any but
/// `administrator` (VTI-CTX-041 item 3).
pub(crate) fn validate_role_in_service(role: &Role) -> Result<(), AppError> {
    if *role == Role::Admin {
        return Err(AppError::Forbidden(
            "a service owner never confers the administrator role (VTI-CTX-041 item 3)".into(),
        ));
    }
    Ok(())
}

/// The additive capabilities `entry` would hold, written by the service owner
/// `me` of `root` (VTI-CTX-042 item 2): only on a sub-service, only those a
/// delegation may carry, and only those `me` holds by name. Without
/// unrestricted act authority — the exception VTI-CTX-042 makes for a
/// delegation within a service, and for nothing else.
pub(crate) fn validate_additive_in_service(
    me: &AclEntry,
    root: &str,
    entry: &AclEntry,
) -> Result<(), AppError> {
    let additive: Vec<Capability> = entry
        .capabilities
        .iter()
        .copied()
        .filter(|c| is_additive(*c))
        .collect();
    if additive.is_empty() {
        return Ok(());
    }
    if !is_sub_service_of(root, entry) {
        return Err(AppError::Forbidden(format!(
            "a service owner carries {additive:?} only to a sub-service: an entry acting in \
             exactly one context strictly beneath its service root `{root}` (VTI-CTX-042)"
        )));
    }
    let not_delegable: Vec<Capability> = additive
        .iter()
        .copied()
        .filter(|c| !DELEGABLE_IN_SERVICE.contains(c))
        .collect();
    if !not_delegable.is_empty() {
        return Err(AppError::Forbidden(format!(
            "a sub-service delegation never carries {not_delegable:?}: only `service-owner`, \
             `context-messaging-release` and `context-secrets-release`, and only where the \
             writer holds them (VTI-CTX-042 item 2); an unrestricted administrator grants \
             anything else"
        )));
    }
    let not_held: Vec<Capability> = additive
        .iter()
        .copied()
        .filter(|c| !me.capabilities.contains(c))
        .collect();
    if !not_held.is_empty() {
        return Err(AppError::Forbidden(format!(
            "this delegation would carry {not_held:?}, which your own entry does not hold — a \
             delegation holds no authority its writer does not (VTI-CTX-042 item 1, \
             VTI-ACL-053)"
        )));
    }
    Ok(())
}

/// The additive capabilities a delegation carries, by wire name, for the
/// audit row (VTI-CTX-042 item 3).
pub(crate) fn additive_names(entry: &AclEntry) -> Vec<String> {
    entry
        .capabilities
        .iter()
        .filter(|c| is_additive(**c))
        .filter_map(|c| serde_json::to_value(c).ok()?.as_str().map(str::to_string))
        .collect()
}

/// `service-owner` was removed from `did`'s entry, which stays: a departure
/// for every sub-service it wrote under the capability (VTI-CTX-045 item 2,
/// spec #230), each suspended in one batch, the entry required as now stored.
/// An update names no adopter, so none is transferred; an administrator or
/// another service owner of the service re-establishes them (VTI-ACL-077).
/// Until this lands they confer nothing already
/// ([`vti_common::acl::service::delegation_stands`]), so a lost race is
/// retried on the fresh row, and a row that regained the capability departs
/// nothing.
pub(crate) async fn depart_sub_services(
    acl_ks: &KeyspaceHandle,
    did: &str,
    actor: &str,
) -> Result<(), AppError> {
    for _ in 0..8 {
        let Some((entry, bytes)) = vti_common::acl::get_acl_entry_with_bytes(acl_ks, did).await?
        else {
            // Removed meanwhile: that removal was a departure of its own.
            return Ok(());
        };
        if vti_common::acl::holds_service_owner(&entry) {
            return Ok(());
        }
        let departure = vti_common::acl::Departure::service_owner_removed(did, bytes, actor);
        if let Some(outcomes) =
            vti_common::acl::depart_acl_entry_if_unchanged(acl_ks, departure, |_, _| false).await?
        {
            if !outcomes.is_empty() {
                tracing::warn!(
                    security_alert = true,
                    did,
                    suspended = outcomes.len(),
                    "service-owner removed: its sub-services are suspended until re-established \
                     (VTI-CTX-045 item 2, VTI-ACL-075)"
                );
            }
            return Ok(());
        }
    }
    Err(AppError::Conflict(format!(
        "service-owner was removed from {did}, but its sub-services could not be suspended \
         while the ACL kept changing; they confer nothing meanwhile — retry the update"
    )))
}

/// Audit what a write did to a service (VTI-CTX-039 item 1, VTI-CTX-042 item
/// 3, VTI-CTX-045 item 2), from the entry before and after it:
///
/// - `service-owner` granted or removed: `acl.service_owner.granted` /
///   `.removed`, naming the entry, its service root and the granter. A removal
///   ends every delegation written under it, so it is also a `security_alert`
///   recommending the administrators rotate the DIDs those delegations held.
/// - A sub-service delegation written or changed:
///   `acl.service.delegation.written`, naming the writer's entry, the
///   delegated entry, its context and the additive capabilities it carries.
///
/// Best effort: the write it reports has already landed.
pub(crate) async fn audit_service_change(
    audit: &vta_audit::SharedAuditSink,
    granter: &AuthClaims,
    before: Option<&AclEntry>,
    after: Option<&AclEntry>,
    channel: &str,
) {
    let owner = |e: Option<&AclEntry>| e.is_some_and(vti_common::acl::holds_service_owner);
    let ownership = match (owner(before), owner(after)) {
        (false, true) => after.map(|e| ("acl.service_owner.granted", e)),
        (true, false) => before.map(|e| ("acl.service_owner.removed", e)),
        _ => None,
    };
    if let Some((action, entry)) = ownership {
        let root = single_context(entry).unwrap_or("-");
        let detail = format!(
            "entry={}; subject={}; serviceRoot={root}; granter={}",
            entry.entry_id.as_deref().unwrap_or("-"),
            entry.did,
            granter.did,
        );
        if action == "acl.service_owner.removed" {
            tracing::warn!(
                security_alert = true, channel, %detail,
                "service-owner removed: every sub-service delegation written under it has ended; \
                 rotate the DIDs those delegations held messaging or secret keys for \
                 (VTI-CTX-045 item 2)"
            );
        } else {
            tracing::info!(channel, %detail, "{action} (VTI-CTX-039)");
        }
        crate::audit::record_with_detail_best_effort(
            audit,
            action,
            &granter.did,
            Some(&entry.did),
            "success",
            Some(channel),
            Some(root),
            Some(&detail),
        )
        .await;
    }
    if let Some(entry) = after.filter(|e| e.sub_service) {
        let changed = before.is_none_or(|b| {
            !b.sub_service
                || b.capabilities != entry.capabilities
                || b.allowed_contexts != entry.allowed_contexts
        });
        if !changed {
            return;
        }
        let context = single_context(entry).unwrap_or("-");
        let detail = format!(
            "writerEntry={}; entry={}; subject={}; context={context}; capabilities={}; writer={}",
            entry.writer_entry.as_deref().unwrap_or("-"),
            entry.entry_id.as_deref().unwrap_or("-"),
            entry.did,
            additive_names(entry).join(","),
            granter.did,
        );
        tracing::info!(channel, %detail, "acl.service.delegation.written (VTI-CTX-042)");
        crate::audit::record_with_detail_best_effort(
            audit,
            "acl.service.delegation.written",
            &granter.did,
            Some(&entry.did),
            "success",
            Some(channel),
            Some(context),
            Some(&detail),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ctx: &[&str], caps: Vec<Capability>) -> AclEntry {
        AclEntry::new("did:key:zE", Role::Application, "t")
            .with_contexts(ctx.iter().map(|c| c.to_string()).collect())
            .with_capabilities(caps)
    }

    fn me() -> AclEntry {
        entry(
            &["svc"],
            vec![
                Capability::ServiceOwner,
                Capability::ContextMessagingRelease,
            ],
        )
    }

    #[test]
    fn vti_ctx_042_a_sub_service_is_one_context_strictly_beneath_the_root() {
        assert!(is_sub_service_of("svc", &entry(&["svc/a"], vec![])));
        assert!(is_sub_service_of("svc", &entry(&["svc/a/b"], vec![])));
        assert!(!is_sub_service_of("svc", &entry(&["svc"], vec![])));
        assert!(!is_sub_service_of("svc", &entry(&["svcx"], vec![])));
        assert!(!is_sub_service_of(
            "svc",
            &entry(&["svc/a", "svc/b"], vec![])
        ));
    }

    #[test]
    fn vti_ctx_041_reach_is_the_root_and_beneath_never_above_or_beside() {
        assert!(within_reach("svc", &entry(&["svc"], vec![])));
        assert!(within_reach("svc", &entry(&["svc/a", "svc/b"], vec![])));
        assert!(!within_reach("svc/a", &entry(&["svc"], vec![])));
        assert!(!within_reach("svc", &entry(&["svc", "other"], vec![])));
        assert!(!within_reach("svc", &entry(&[], vec![])));
        let mut approver = entry(&[], vec![]);
        approver.approve_scope = ApproveScope::All;
        assert!(!within_reach("svc", &approver));
    }

    #[test]
    fn vti_ctx_042_a_delegation_carries_only_what_its_writer_holds() {
        let ok = entry(&["svc/a"], vec![Capability::ContextMessagingRelease]);
        assert!(validate_additive_in_service(&me(), "svc", &ok).is_ok());
        let not_held = entry(&["svc/a"], vec![Capability::ContextSecretsRelease]);
        assert!(validate_additive_in_service(&me(), "svc", &not_held).is_err());
        let not_delegable = entry(&["svc/a"], vec![Capability::PersonaHolder]);
        assert!(validate_additive_in_service(&me(), "svc", &not_delegable).is_err());
        let at_root = entry(&["svc"], vec![Capability::ContextMessagingRelease]);
        assert!(validate_additive_in_service(&me(), "svc", &at_root).is_err());
    }

    #[test]
    fn vti_ctx_041_a_service_owner_never_confers_administration() {
        assert!(validate_role_in_service(&Role::Admin).is_err());
        assert!(validate_role_in_service(&Role::Initiator).is_ok());
    }
}
