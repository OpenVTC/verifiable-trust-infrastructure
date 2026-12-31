use crate::acl::{
    AclEntry, ApproveScope, ContextDirection, Role, acl_entry_matches_context, delete_acl_entry,
    get_acl_entry, list_acl_entries,
};
use crate::cli_store::CliStore;
use crate::config::AppConfig;
use dialoguer::Confirm;
#[allow(unused_imports)]
use std::ops::Deref as _;
use std::path::PathBuf;
use vta_cli_common::render::shown;
use vta_cli_common::{tell, tell_err};
use vti_common::acl::{Dependant, RevocationRecord};

/// Create an ACL entry directly in the store.
///
/// **Break-glass: no authorization check is performed.** There is no
/// authenticated caller on this surface — it is direct store access by whoever
/// holds the filesystem — so `validate_role_assignment`,
/// `validate_acl_modification` and `validate_approve_scope_grant` are not
/// consulted. That matches what `run_acl_update` already does, and it is the
/// point of the surface rather than an omission: this is the path that exists
/// when the daemon is down and the online `pnm acl create` cannot be reached.
/// The `Create` help text states it so nobody reads the missing super-admin
/// check as a bug.
///
/// The gap this closes: `vta import-did` was the only offline entry-minting
/// path, and it hardcodes an admin role with empty contexts behind the
/// bootstrap seal. It cannot mint a reader entry and cannot set an approve
/// scope — so with `update` unable to change `approve_scope` either (until
/// now), there was no offline route to an approver entry at all.
#[allow(clippy::too_many_arguments)]
pub async fn run_acl_create(
    config_path: Option<PathBuf>,
    did: String,
    role: String,
    label: Option<String>,
    contexts: Vec<String>,
    expires: Option<String>,
    step_up_approver: Option<String>,
    step_up_require: Option<String>,
    approve_all: bool,
    approve_contexts: Vec<String>,
    capabilities: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let role = Role::parse(&role)?;
    let capabilities = parse_capabilities(&role, &capabilities)?;
    let expires_at = expires
        .as_deref()
        .map(parse_duration_to_expiry)
        .transpose()?;
    let step_up_require =
        crate::operations::acl::parse_step_up_require(step_up_require.as_deref())?;
    let approve_scope = if approve_all {
        ApproveScope::All
    } else if !approve_contexts.is_empty() {
        ApproveScope::Contexts(approve_contexts)
    } else {
        ApproveScope::None
    };

    // Shape validation still applies — it is not an authorization check. A
    // context id of `""` or `a//b` is unstorable through every other path
    // (#747), and the break-glass surface should not be the one that plants a
    // malformed id in the store.
    for ctx in contexts.iter().chain(match &approve_scope {
        ApproveScope::Contexts(cs) => cs.iter(),
        _ => [].iter(),
    }) {
        vti_common::context_path::validate_context_path(ctx)?;
    }

    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    if get_acl_entry(&acl_ks, &did).await?.is_some() {
        return Err(format!(
            "an ACL entry already exists for {did} — use 'vta acl update' to change it"
        )
        .into());
    }
    // Never a DID document's key as the subject's credential (VTI-KEY-021).
    cs.refuse_a_did_documents_key(&did).await?;

    let entry = AclEntry::new(&did, role, "vta-cli (break-glass)")
        .with_label(label)
        .with_contexts(contexts)
        .with_expires_at(expires_at)
        .with_step_up_approver(step_up_approver)
        .with_step_up_require(step_up_require)
        .with_approve_scope(approve_scope)
        .with_capabilities(capabilities);

    // The check above is for the friendly message; this write is what holds:
    // it lands only while the DID still has no entry, so an entry written
    // meanwhile (by the running service, say) is never replaced.
    if vti_common::acl::create_acl_entry_if_absent(&acl_ks, &entry, None)
        .await?
        .is_err()
    {
        return Err(format!(
            "an ACL entry already exists for {did} — use 'vta acl update' to change it"
        )
        .into());
    }
    cs.audit_or_undo("acl.create", &did, None, || delete_acl_entry(&acl_ks, &did))
        .await?;
    cs.persist().await?;

    eprintln!("ACL entry created:\n");
    print_entry_details(&entry);
    Ok(())
}

/// Parse `--capabilities` values for an entry of `role`, refusing what the
/// role cannot carry.
///
/// Names go through the same parser every other transport uses
/// ([`parse_capability_names`](crate::operations::acl::parse_capability_names)),
/// so an unknown name is refused rather than skipped. A name outside the role's
/// ceiling is refused too (VTI-ACL-031): an entry's list only narrows its role,
/// so storing one would report success for a capability the entry never holds.
/// Additive capabilities pass that check because no role carries them; the
/// break-glass CLI runs with local super-admin authority, which is what granting
/// one needs (VTI-ACL-033).
///
/// Blank names are dropped, so `--capabilities ''` is the empty list: "whatever
/// the role implies".
fn parse_capabilities(
    role: &Role,
    names: &[String],
) -> Result<Vec<vti_common::acl::Capability>, Box<dyn std::error::Error>> {
    let names: Vec<String> = names
        .iter()
        .map(|n| n.trim())
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect();
    let capabilities = crate::operations::acl::parse_capability_names(&names)?;
    let beyond = vti_common::acl::capabilities_beyond_role(role, &capabilities);
    if !beyond.is_empty() {
        return Err(format!(
            "role {role} does not carry {beyond:?}; an entry's capabilities can only narrow \
             what its role allows, never widen it"
        )
        .into());
    }
    Ok(capabilities)
}

/// `N[s|m|h|d|w]` (or bare seconds) from now, as an absolute epoch. Mirrors
/// `vta_cli_common::duration`, which this crate does not depend on.
fn parse_duration_to_expiry(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty --expires value".into());
    }
    let (num, mult) = match s.as_bytes().last().copied() {
        Some(b's') => (&s[..s.len() - 1], 1u64),
        Some(b'm') => (&s[..s.len() - 1], 60),
        Some(b'h') => (&s[..s.len() - 1], 3_600),
        Some(b'd') => (&s[..s.len() - 1], 86_400),
        Some(b'w') => (&s[..s.len() - 1], 604_800),
        Some(c) if c.is_ascii_digit() => (s, 1),
        _ => return Err(format!("invalid --expires '{s}' (use N[s|m|h|d|w])").into()),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid --expires number in '{s}'"))?;
    if n == 0 {
        return Err("--expires must be positive".into());
    }
    Ok(crate::auth::session::now_epoch().saturating_add(n.saturating_mul(mult)))
}

pub async fn run_acl_list(
    config_path: Option<PathBuf>,
    context: Option<String>,
    role: Option<String>,
    direction: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let role_filter = role.map(|r| Role::parse(&r)).transpose()?;
    let direction: ContextDirection = match direction {
        Some(d) => d.parse()?,
        None => ContextDirection::default(),
    };
    // Inert without a context, and saying so beats listing the whole ACL to an
    // operator who believes they asked for a subtree.
    if context.is_none() && direction != ContextDirection::default() {
        return Err(format!(
            "--direction {direction} filters a context and --context was not given"
        )
        .into());
    }

    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    let mut entries = list_acl_entries(&acl_ks).await?;

    // Apply filters
    if let Some(ref role) = role_filter {
        entries.retain(|e| &e.role == role);
    }
    if let Some(ref ctx) = context {
        // Shared with the online `list_acl` so the two surfaces cannot answer
        // the same question differently — including which *direction* the
        // context filter reads. The previous `is_empty() || contains()`
        // matched an *acts-nowhere* entry under every context.
        entries.retain(|e| acl_entry_matches_context(e, ctx, direction));
    }

    if entries.is_empty() {
        eprintln!("No ACL entries found.");
        return Ok(());
    }

    print_entries(&entries);
    Ok(())
}

fn print_entries(entries: &[AclEntry]) {
    only_tell!();
    tell_err!("{} ACL entries:\n", entries.len());
    for entry in entries {
        tell_err!("  DID:      {}", shown(&entry.did));
        tell_err!("  Role:     {}", shown(&format_role(entry)));
        if let Some(label) = &entry.label {
            tell_err!("  Label:    {}", shown(label));
        }
        tell_err!("  Contexts: {}", shown(&format_contexts(entry)));
        tell_err!("  Created:  {}", format_timestamp(entry.created_at));
        tell_err!("");
    }
}

pub async fn run_acl_get(
    config_path: Option<PathBuf>,
    did: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    let Some(entry) = get_acl_entry(&acl_ks, &did).await? else {
        let named = crate::operations::acl_move::named_offline(&acl_ks, &did).await?;
        return Err(no_entry(&named).into());
    };

    print_entry_details(&entry);
    Ok(())
}

/// Resolve the three mutually-exclusive approve flags into a wire value.
/// `None` leaves the scope unchanged; revoking needs its own flag because an
/// empty list cannot mean both "confer nothing" and "don't touch it".
fn approve_scope_from_flags(
    approve_all: bool,
    approve_contexts: Option<Vec<String>>,
    approve_none: bool,
) -> Option<ApproveScope> {
    if approve_none {
        Some(ApproveScope::None)
    } else if approve_all {
        Some(ApproveScope::All)
    } else {
        approve_contexts.map(ApproveScope::Contexts)
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_acl_update(
    config_path: Option<PathBuf>,
    did: String,
    role: Option<String>,
    label: Option<String>,
    contexts: Option<Vec<String>>,
    step_up_approver: Option<String>,
    step_up_require: Option<String>,
    approve_all: bool,
    approve_contexts: Option<Vec<String>>,
    approve_none: bool,
    capabilities: Option<Vec<String>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let approve_scope = approve_scope_from_flags(approve_all, approve_contexts, approve_none);
    if role.is_none()
        && label.is_none()
        && contexts.is_none()
        && step_up_approver.is_none()
        && step_up_require.is_none()
        && approve_scope.is_none()
        && capabilities.is_none()
    {
        return Err("nothing to update — specify --role, --label, --contexts, \
             --step-up-approver, --step-up-require, --approve-all, \
             --approve-contexts, --approve-none, or --capabilities"
            .into());
    }

    let new_role = role.map(|r| Role::parse(&r)).transpose()?;

    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    // Empty or `none` clears the requirement, `self` sets it; a delegated
    // mode is refused here as on every other write path.
    let step_up_require = step_up_require
        .map(|require| crate::operations::acl::parse_step_up_require(Some(&require)))
        .transpose()?;

    // Applied to the entry as it stands when the write lands and written only
    // while it is still those bytes (re-read and re-applied on a lost race),
    // so a change the running service made meanwhile is not overwritten.
    let mut before = None;
    let updated = vti_common::acl::modify_acl_entry(&acl_ks, &did, |entry| {
        before = Some(entry.clone());
        if let Some(role) = &new_role {
            entry.role = role.clone();
        }
        if let Some(label) = &label {
            entry.label = if label.is_empty() {
                None
            } else {
                Some(label.clone())
            };
        }
        if let Some(contexts) = &contexts {
            entry.allowed_contexts = contexts.clone();
        }
        if let Some(approver) = &step_up_approver {
            // Empty string clears the delegated approver; any value sets it.
            entry.step_up_approver = if approver.is_empty() {
                None
            } else {
                Some(approver.clone())
            };
        }
        if let Some(require) = &step_up_require {
            entry.step_up_require = *require;
        }
        if let Some(scope) = &approve_scope {
            entry.approve_scope = scope.clone();
        }
        if let Some(names) = &capabilities {
            // Replaces rather than merges, so an operator can narrow as well
            // as widen; an empty list (`--capabilities ''`) means "whatever
            // the role implies", which is what an entry written before
            // capabilities existed already meant. Checked against the
            // post-update role, as the `acl/update` operation does.
            entry.capabilities = parse_capabilities(&entry.role, names)
                .map_err(|e| vti_common::error::AppError::Validation(e.to_string()))?;
        }
        // An offline role change is held to the same ceiling as the running
        // service's (VTI-ACL-111): a DID-qualified sign-attestation grant stays
        // on an initiator or application entry only.
        crate::operations::attestation_grants::require_grants_admitted(
            &entry.role,
            &entry.attestation_grants,
        )?;
        Ok(())
    })
    .await?;
    let Some((entry, ())) = updated else {
        let named = crate::operations::acl_move::named_offline(&acl_ks, &did).await?;
        return Err(no_entry(&named).into());
    };
    let before = before.ok_or("the ACL entry was not read")?;

    // The undo puts back the entry as it was read, and only while the row is
    // still the one this update wrote.
    let written = serde_json::to_vec(&entry)?;
    cs.audit_or_undo("acl.update", &did, None, || async {
        if vti_common::acl::replace_acl_entry_if_unchanged(&acl_ks, written, &before, None).await? {
            Ok(())
        } else {
            Err(vti_common::error::AppError::Conflict(format!(
                "the ACL entry for {did} changed again before this update could be undone"
            )))
        }
    })
    .await?;
    cs.persist().await?;

    eprintln!("ACL entry updated:\n");
    print_entry_details(&entry);
    Ok(())
}

pub async fn run_acl_delete(
    config_path: Option<PathBuf>,
    did: String,
    skip_confirm: bool,
    suspend_dependants: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    let Some((entry, bytes)) = vti_common::acl::get_acl_entry_with_bytes(&acl_ks, &did).await?
    else {
        let named = crate::operations::acl_move::named_offline(&acl_ks, &did).await?;
        return Err(no_entry(&named).into());
    };
    // VTI-ACL-076: a removal states what becomes of the entries and grants the
    // entry wrote. Offline there is no adopter to name, so the one disposition
    // is suspension, and it is stated by flag.
    let dependants = vti_common::acl::acl_dependants_of(&acl_ks, &entry).await?;
    if !dependants.is_empty() && !suspend_dependants {
        return Err(format!(
            "{did} stands behind {} dependant(s) — entries or grants it wrote — and its removal \
             must say what becomes of them (VTI-ACL-076). Rerun with --suspend-dependants to \
             suspend them, or revoke it against the running VTA naming an adopting \
             administrator. Nothing was deleted.",
            dependants.len()
        )
        .into());
    }

    show_deletion(&entry, &dependants);

    if !skip_confirm
        && !Confirm::new()
            .with_prompt("Delete this ACL entry?")
            .default(false)
            .interact()?
    {
        eprintln!("Aborted.");
        return Ok(());
    }

    // A revocation, so it writes the record (VTI-ACL-083, and VTI-ACL-089 for
    // an offline writer). Only the entry the operator was shown and
    // confirmed: one changed since (by the running service, say) is left for
    // the operator to look at again.
    let record_before = vti_common::acl::get_revocation_record_with_bytes(&acl_ks, &did)
        .await?
        .map(|(_, b)| b);
    if !vti_common::acl::revoke_acl_entry_if_unchanged(
        &acl_ks,
        &did,
        bytes,
        None,
        "vta-cli (break-glass)",
    )
    .await?
    {
        return Err(format!(
            "the ACL entry for {did} changed after it was shown; nothing was deleted — run \
             the command again to see it as it is now"
        )
        .into());
    }
    let record_written = vti_common::acl::get_revocation_record_with_bytes(&acl_ks, &did)
        .await?
        .map(|(_, b)| b)
        .ok_or("the revocation record just written is missing")?;
    // The undo puts the entry and the record back only while nothing has
    // changed either since.
    let suspended_any = !dependants.is_empty();
    cs.audit_or_undo("acl.delete", &did, None, || async {
        // The dependants were suspended in the removal's batch: putting the
        // entry back does not lift their suspension, so the removal is not
        // undone. Each suspension's own event row is in the keyspace and
        // reaches the audit log when the VTA starts (VTI-ACL-079).
        if suspended_any {
            return Err(vti_common::error::AppError::Conflict(format!(
                "{did}'s dependants were suspended with it; re-establish them with \
                 acl/suspended/re-establish once the VTA is running"
            )));
        }
        if vti_common::acl::undo_revocation(&acl_ks, &entry, record_before, record_written).await? {
            Ok(())
        } else {
            Err(vti_common::error::AppError::Conflict(format!(
                "the ACL entry or the revocation record for {did} changed before this delete \
                 could be undone"
            )))
        }
    })
    .await?;
    cs.persist().await?;

    tell_err!("ACL entry deleted and revoked: {}", shown(&did));
    Ok(())
}

pub async fn run_acl_revoked(
    config_path: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;
    let records = vti_common::acl::list_revocation_records(&acl_ks).await?;
    if records.is_empty() {
        eprintln!("No revocation records.");
        return Ok(());
    }
    records.iter().for_each(show_revoked);
    Ok(())
}

fn show_revoked(record: &RevocationRecord) {
    only_tell!();
    tell!(
        "{}  barred from: {}",
        shown(&record.subject),
        shown(&record.scope.to_string())
    );
    for ev in &record.revocations {
        tell!(
            "    revoked {} by {} (reach: {})",
            format_timestamp(ev.revoked_at),
            shown(&ev.revoked_by),
            shown(&ev.scope.to_string())
        );
    }
}

/// What `vta acl lift-revocation` asks about.
fn show_lift(did: &str, record: &RevocationRecord) {
    only_tell!();
    tell_err!(
        "About to lift the revocation of {}, barred from: {}",
        shown(did),
        shown(&record.scope.to_string())
    );
    tell_err!("  It may then be enrolled there again. This grants nothing by itself.");
    tell_err!();
}

pub async fn run_acl_lift_revocation(
    config_path: Option<PathBuf>,
    did: String,
    reason: String,
    skip_confirm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if reason.trim().is_empty() {
        return Err("--reason must say why the DID may come back".into());
    }
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    let (record, bytes) = vti_common::acl::get_revocation_record_with_bytes(&acl_ks, &did)
        .await?
        .ok_or_else(|| format!("no revocation record for {did}"))?;
    show_lift(&did, &record);
    if !skip_confirm
        && !Confirm::new()
            .with_prompt("Lift this revocation?")
            .default(false)
            .interact()?
    {
        eprintln!("Aborted.");
        return Ok(());
    }

    // VTI-ACL-088: the audit row first; no row, no lift.
    let detail = format!("lifted scope: {}; reason: {reason}", record.scope);
    cs.audit_break_glass_with_detail("acl.revocation.lift", &did, &detail)
        .await
        .map_err(|e| {
            format!("the lift's audit row could not be written ({e}); nothing was lifted")
        })?;
    tracing::warn!(
        security_alert = true,
        did = %did,
        scope = %record.scope,
        reason = %reason,
        "revocation record lifted offline (VTI-ACL-087)"
    );
    if !vti_common::acl::lift_revocation_record_if_unchanged(&acl_ks, &did, bytes).await? {
        return Err(format!(
            "the revocation record for {did} changed after it was shown (revoked again, \
             perhaps); nothing was lifted — run the command again to see it as it is now"
        )
        .into());
    }
    cs.persist().await?;
    tell_err!(
        "Revocation lifted: {}. Enrol it with `vta acl create` if it should come back.",
        shown(&did)
    );
    Ok(())
}

/// What `vta acl delete` asks about.
fn show_deletion(entry: &AclEntry, dependants: &[Dependant]) {
    only_tell!();
    tell_err!("About to delete:");
    tell_err!();
    print_entry_details(entry);
    tell_err!(
        "  Deleting revokes: {} cannot be enrolled again in {} until the revocation is \
         lifted (`vta acl lift-revocation`).",
        shown(&entry.did),
        shown(&vti_common::acl::Reach::of_entry(entry).to_string())
    );
    tell_err!();
    if dependants.is_empty() {
        return;
    }
    tell_err!(
        "  It wrote {} dependant(s); each is suspended, confers nothing until an \
         administrator re-establishes it, and is withdrawn after the review period \
         (VTI-ACL-075, VTI-ACL-078):",
        dependants.len()
    );
    for d in dependants {
        tell_err!(
            "    {} {}{}",
            d.kind.as_str(),
            shown(d.subject.as_deref().unwrap_or("-")),
            d.resource
                .as_deref()
                .map(|r| format!(" ({})", shown(r)))
                .unwrap_or_default()
        );
    }
    tell_err!();
}

/// The refusal of a DID without an entry. It may name the entry that took its place.
fn no_entry(named: &str) -> String {
    format!("no ACL entry found for {}", shown(named))
}

/// What `vta bootstrap-admin` shows before it goes on.
pub(crate) fn show_super_admins(admins: &[&AclEntry]) {
    only_tell!();
    tell_err!("WARNING: {} existing super admin(s) found:", admins.len());
    for admin in admins {
        tell_err!(
            "  - {} ({})",
            shown(&admin.did),
            shown(admin.label.as_deref().unwrap_or("no label"))
        );
    }
    tell_err!();
}

fn print_entry_details(entry: &AclEntry) {
    only_tell!();
    tell_err!("  DID:        {}", shown(&entry.did));
    tell_err!("  Role:       {}", shown(&format_role(entry)));
    if let Some(label) = &entry.label {
        tell_err!("  Label:      {}", shown(label));
    }
    tell_err!("  Contexts:   {}", shown(&format_contexts(entry)));
    tell_err!("  Created:    {}", format_timestamp(entry.created_at));
    tell_err!("  Created by: {}", shown(&entry.created_by));
    tell_err!();
}

/// Role-aware, for the same reason as the `pnm` copy in
/// `vta-cli-common::commands::acl`: an empty `allowed_contexts` grants every
/// context to an admin (`is_super_admin`) and none to any other role
/// (`has_context_access` iterates the list, and an empty list matches nothing).
/// Rendering both as `(unrestricted)` said the opposite of the truth for every
/// non-admin entry.
fn format_contexts(entry: &AclEntry) -> String {
    entry.act_scope().to_string()
}

fn format_role(entry: &AclEntry) -> String {
    if entry.is_super_admin() {
        "admin (super admin)".into()
    } else {
        entry.role.to_string()
    }
}

/// `epoch` (Unix seconds) in the operator's local time; the bare number where it
/// is past what the layout writes (the year 9999).
fn format_timestamp(epoch: u64) -> String {
    use vta_cli_common::time_fmt::{Layout, format_local};
    // 9999-12-31T23:59:59Z: later instants have no four-digit year.
    const LAST: u64 = 253_402_300_799;
    match std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(epoch)) {
        Some(at) if epoch <= LAST => format_local(at, Layout::Full),
        _ => format!("{epoch}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_cli_common::test_support::stays_in_its_place;
    use vti_common::acl::Capability;
    use vti_common::acl::{Reach, RevocationEvent};

    #[test]
    fn what_a_deletion_asks_about_stays_in_its_place() {
        let answer = serde_json::json!({
            "did": "did:key:z6MkA", "label": "laptop", "context": "lab",
            "by": "did:key:z6MkB", "subject": "did:key:z6MkC", "resource": "grant-1",
        });
        stays_in_its_place(&answer, |v| {
            let is = |k: &str| v[k].as_str().unwrap().to_string();
            let entry = AclEntry::new(is("did"), Role::Initiator, is("by"))
                .with_label(Some(is("label")))
                .with_contexts(vec![is("context")]);
            let mut grant = Dependant::entry(is("subject"));
            grant.resource = Some(is("resource"));
            show_deletion(&entry, &[grant]);
        });
    }

    #[test]
    fn the_entries_of_a_list_stay_in_their_place() {
        let answer = serde_json::json!({
            "did": "did:key:z6MkA", "label": "laptop", "context": "lab",
        });
        stays_in_its_place(&answer, |v| {
            let is = |k: &str| v[k].as_str().unwrap().to_string();
            let entry = AclEntry::new(is("did"), Role::Initiator, "did:key:z6MkB")
                .with_label(Some(is("label")))
                .with_contexts(vec![is("context")]);
            print_entries(&[entry]);
        });
    }

    #[test]
    fn a_did_without_an_entry_stays_in_its_place() {
        let answer = serde_json::json!({ "named": "did:key:z6MkA" });
        stays_in_its_place(&answer, |v| {
            tell_err!("{}", no_entry(v["named"].as_str().unwrap()));
        });
        assert_eq!(
            no_entry("a\u{1b}[2J\nb"),
            "no ACL entry found for a\\u{1b}[2J\\nb"
        );
    }

    #[test]
    fn the_super_admins_stay_in_their_place() {
        let answer = serde_json::json!({ "did": "did:key:z6MkA", "label": "laptop" });
        stays_in_its_place(&answer, |v| {
            let is = |k: &str| v[k].as_str().unwrap().to_string();
            let admin = AclEntry::new(is("did"), Role::Admin, "cli").with_label(Some(is("label")));
            show_super_admins(&[&admin]);
        });
    }

    #[test]
    fn a_revocation_stays_in_its_place() {
        let answer = serde_json::json!({
            "did": "did:key:z6MkA", "context": "lab", "by": "did:key:z6MkB",
        });
        let record = |v: &serde_json::Value| {
            let is = |k: &str| v[k].as_str().unwrap().to_string();
            let scope = Reach::of_entry(
                &AclEntry::new(is("did"), Role::Initiator, is("by"))
                    .with_contexts(vec![is("context")]),
            );
            RevocationRecord {
                subject: is("did"),
                scope: scope.clone(),
                revocations: vec![RevocationEvent {
                    revoked_by: is("by"),
                    revoked_at: 0,
                    scope,
                }],
            }
        };
        stays_in_its_place(&answer, |v| show_revoked(&record(v)));
        stays_in_its_place(&answer, |v| {
            let record = record(v);
            show_lift(&record.subject, &record);
        });
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// VTI-ACL-031: a capability the role cannot carry is refused at the CLI,
    /// as on the `acl/create` and `acl/update` operations, rather than stored
    /// and silently ignored.
    #[test]
    fn a_capability_outside_the_roles_ceiling_is_refused() {
        let err = parse_capabilities(&Role::Reader, &names(&["key-export"]))
            .expect_err("a reader cannot carry key-export");
        assert!(err.to_string().contains("does not carry"), "{err}");
    }

    /// Additive capabilities sit outside every role's ceiling by construction,
    /// so the ceiling check lets them through (VTI-ACL-033).
    #[test]
    fn an_additive_capability_passes_the_ceiling() {
        assert_eq!(
            parse_capabilities(&Role::Initiator, &names(&["context-create"])).unwrap(),
            vec![Capability::ContextCreate]
        );
    }

    /// `--capabilities ''` reaches here as `[""]`; it is the empty list, which
    /// clears an entry back to whatever its role implies.
    #[test]
    fn an_empty_value_clears_the_list() {
        assert!(
            parse_capabilities(&Role::Initiator, &names(&[""]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn an_unknown_capability_is_refused() {
        assert!(parse_capabilities(&Role::Admin, &names(&["no-such-thing"])).is_err());
    }

    /// VTI-KEY-021 holds on the break-glass surface too: `vta acl create` for
    /// the `did:key` of a DID's verification method is refused and audited,
    /// and nothing is written; a key minted as an admin credential is not.
    ///
    /// Gated on `config-seed` (the store's seed comes from the config, no OS
    /// keyring), as the other offline-CLI tests are; the crate's own
    /// dev-dependency turns it on.
    #[cfg(feature = "config-seed")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vti_key_021_break_glass_refuses_a_dids_key_as_a_subject() {
        use vta_sdk::keys::{KeyOrigin, KeyPurpose, KeyRecord, KeyStatus, KeyType};

        const VM: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        const ADMIN: &str = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "[store]\ndata_dir = \"{}\"\n\n[secrets]\nseed = \"{}\"\n",
                data_dir.display(),
                hex::encode([9u8; 64])
            ),
        )
        .unwrap();

        let config = AppConfig::load(Some(config_path.clone())).unwrap();
        {
            let cs = CliStore::open(&config).await.unwrap();
            let keys_ks = cs.keyspace(crate::keyspaces::KEYS).unwrap();
            for (key_id, public_key, purpose) in [
                (
                    "did:webvh:QmS:registry.example#key-0",
                    VM,
                    KeyPurpose::DidVerificationMethod,
                ),
                ("admin-key", ADMIN, KeyPurpose::AdminCredential),
            ] {
                let now = affinidi_time::now();
                let record = KeyRecord {
                    owner: None,
                    owner_handle: None,
                    key_id: key_id.into(),
                    derivation_path: "m/26'/2'/1'/0'".into(),
                    key_type: KeyType::Ed25519,
                    status: KeyStatus::Active,
                    public_key: public_key.into(),
                    label: None,
                    context_id: None,
                    seed_id: None,
                    exportable: None,
                    origin: KeyOrigin::Derived,
                    purpose: Some(purpose),
                    created_at: now,
                    updated_at: now,
                };
                keys_ks
                    .insert(crate::keys::store_key(key_id), &record)
                    .await
                    .unwrap();
            }
            cs.persist().await.unwrap();
        }

        let create = |did: String| {
            run_acl_create(
                Some(config_path.clone()),
                did,
                "admin".into(),
                None,
                Vec::new(),
                None,
                None,
                None,
                false,
                Vec::new(),
                Vec::new(),
            )
        };
        let refused = format!("did:key:{VM}");
        let err = create(refused.clone())
            .await
            .expect_err("a DID's key is refused");
        assert!(err.to_string().contains("VTI-KEY-021"), "{err}");
        create(format!("did:key:{ADMIN}"))
            .await
            .expect("an admin credential is allowed");

        let cs = CliStore::open(&config).await.unwrap();
        let acl_ks = cs.keyspace(crate::keyspaces::ACL).unwrap();
        assert!(get_acl_entry(&acl_ks, &refused).await.unwrap().is_none());
        let audit_ks = cs.keyspace(crate::keyspaces::AUDIT).unwrap();
        // The break-glass sink is the chained one: each row is an envelope
        // whose `event.data` carries the action and outcome.
        let denied: Vec<serde_json::Value> = audit_ks
            .prefix_iter_raw("log:")
            .await
            .unwrap()
            .iter()
            .filter_map(|(_, v)| serde_json::from_slice::<serde_json::Value>(v).ok())
            .filter(|row| {
                row["event"]["data"]["action"]
                    == crate::operations::acl_subject::SUBJECT_REFUSED_ACTION
                    && row["event"]["data"]["outcome"] == "denied"
            })
            .collect();
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0]["target_did_plain"], refused.as_str());
    }
}
