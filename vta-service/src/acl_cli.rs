use crate::acl::{
    AclEntry, ApproveScope, ContextDirection, Role, acl_entry_matches_context, delete_acl_entry,
    get_acl_entry, list_acl_entries, store_acl_entry,
};
use crate::cli_store::CliStore;
use crate::config::AppConfig;
use chrono::{TimeZone, Utc};
use dialoguer::Confirm;
#[allow(unused_imports)]
use std::ops::Deref as _;
use std::path::PathBuf;
use vta_cli_common::tell_err;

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

    let entry = AclEntry::new(&did, role, "vta-cli (break-glass)")
        .with_label(label)
        .with_contexts(contexts)
        .with_expires_at(expires_at)
        .with_step_up_approver(step_up_approver)
        .with_step_up_require(step_up_require)
        .with_approve_scope(approve_scope)
        .with_capabilities(capabilities);

    store_acl_entry(&acl_ks, &entry).await?;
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

#[deny(clippy::print_stdout, clippy::print_stderr)]
fn print_entries(entries: &[AclEntry]) {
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

    let Some(mut entry) = get_acl_entry(&acl_ks, &did).await? else {
        let named = crate::operations::acl_move::named_offline(&acl_ks, &did).await?;
        return Err(no_entry(&named).into());
    };
    let before = entry.clone();

    if let Some(role) = new_role {
        entry.role = role;
    }
    if let Some(label) = label {
        entry.label = if label.is_empty() { None } else { Some(label) };
    }
    if let Some(contexts) = contexts {
        entry.allowed_contexts = contexts;
    }
    if let Some(approver) = step_up_approver {
        // Empty string clears the delegated approver; any value sets it.
        entry.step_up_approver = if approver.is_empty() {
            None
        } else {
            Some(approver)
        };
    }
    if let Some(require) = step_up_require {
        // Empty string clears the per-entry override; otherwise parse + validate.
        entry.step_up_require = if require.trim().is_empty() {
            None
        } else {
            crate::operations::acl::parse_step_up_require(Some(&require))?
        };
    }

    if let Some(scope) = approve_scope {
        entry.approve_scope = scope;
    }

    if let Some(names) = capabilities {
        // Replaces rather than merges, so an operator can narrow as well as
        // widen; an empty list (`--capabilities ''`) means "whatever the role
        // implies", which is what an entry written before capabilities existed
        // already meant. Checked against the post-update role, as the
        // `acl/update` operation does.
        entry.capabilities = parse_capabilities(&entry.role, &names)?;
    }

    store_acl_entry(&acl_ks, &entry).await?;
    cs.audit_or_undo("acl.update", &did, None, || {
        store_acl_entry(&acl_ks, &before)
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
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    let Some(entry) = get_acl_entry(&acl_ks, &did).await? else {
        let named = crate::operations::acl_move::named_offline(&acl_ks, &did).await?;
        return Err(no_entry(&named).into());
    };

    eprintln!("About to delete:\n");
    print_entry_details(&entry);

    if !skip_confirm
        && !Confirm::new()
            .with_prompt("Delete this ACL entry?")
            .default(false)
            .interact()?
    {
        eprintln!("Aborted.");
        return Ok(());
    }

    delete_acl_entry(&acl_ks, &did).await?;
    cs.audit_or_undo("acl.delete", &did, None, || {
        store_acl_entry(&acl_ks, &entry)
    })
    .await?;
    cs.persist().await?;

    tell_err!("ACL entry deleted: {}", shown(&did));
    Ok(())
}

/// A stored value on one line: line breaks, control and format characters are escaped. The other
/// characters that show nothing are removed when `tell!` prints the line.
pub(crate) fn shown(value: &str) -> String {
    vta_sdk::untrusted_text::sanitize_display_bounded(value, 8192)
}

/// The refusal of a DID without an entry. It may name the entry that took its place.
fn no_entry(named: &str) -> String {
    format!("no ACL entry found for {}", shown(named))
}

/// What `vta bootstrap-admin` shows before it goes on.
#[deny(clippy::print_stdout, clippy::print_stderr)]
pub(crate) fn show_super_admins(admins: &[&AclEntry]) {
    tell_err!("WARNING: {} existing super admin(s) found:", admins.len());
    for admin in admins {
        tell_err!(
            "  - {} ({})",
            shown(&admin.did),
            shown(admin.label.as_deref().unwrap_or("no label"))
        );
    }
    tell_err!("");
}

#[deny(clippy::print_stdout, clippy::print_stderr)]
fn print_entry_details(entry: &AclEntry) {
    tell_err!("  DID:        {}", shown(&entry.did));
    tell_err!("  Role:       {}", shown(&format_role(entry)));
    if let Some(label) = &entry.label {
        tell_err!("  Label:      {}", shown(label));
    }
    tell_err!("  Contexts:   {}", shown(&format_contexts(entry)));
    tell_err!("  Created:    {}", format_timestamp(entry.created_at));
    tell_err!("  Created by: {}", shown(&entry.created_by));
    tell_err!("");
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

fn format_timestamp(epoch: u64) -> String {
    match Utc.timestamp_opt(epoch as i64, 0) {
        chrono::LocalResult::Single(dt) => dt
            .with_timezone(&chrono::Local)
            .format("%Y-%m-%d %H:%M:%S %:z")
            .to_string(),
        _ => format!("{epoch}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_cli_common::test_support::stays_in_its_place;
    use vti_common::acl::Capability;

    #[test]
    fn what_a_deletion_asks_about_stays_in_its_place() {
        let answer = serde_json::json!({
            "did": "did:key:z6MkA", "label": "laptop", "context": "lab",
            "by": "did:key:z6MkB",
        });
        stays_in_its_place(&answer, |v| {
            let is = |k: &str| v[k].as_str().unwrap().to_string();
            let entry = AclEntry::new(is("did"), Role::Initiator, is("by"))
                .with_label(Some(is("label")))
                .with_contexts(vec![is("context")]);
            print_entry_details(&entry);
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
}
