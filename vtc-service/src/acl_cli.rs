//! Offline ACL management for the `vtc` CLI.
//!
//! `vtc acl {list,add,remove}` — direct fjall access to the `acl`
//! keyspace, no running daemon and no auth ceremony (the operator's
//! filesystem access *is* the authority, same trust model as
//! `vtc create-did-key --admin` and `vtc admin invite`). Run on a
//! **stopped** daemon — fjall takes an exclusive lock, so the commands
//! fail while the server holds the store open. Not for TEE deployments
//! (the store lives behind the vsock proxy there).
//!
//! For online ACL management against a running VTC, use the admin UI
//! (ACL plugin), `cnm`, or the signed `acl/*` Trust Tasks.

use crate::store::keyspaces;
use vta_sdk::display_name::{NameBook, NameSource};
use vti_common::terminal::shown;

use std::path::PathBuf;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::acl::{
    AdminAuthority, AdminRole, CapRef, CapabilityGrant, CapabilityScope, VtcAclEntry, VtcRole,
    get_acl_entry, list_acl_entries, upsert_acl_entry,
};
use crate::config::AppConfig;

type CliResult = Result<(), Box<dyn std::error::Error>>;

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// `vtc acl list` — print every ACL entry.
pub async fn run_acl_list(config_path: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    // Encrypted keyspaces open under the storage key (SEC-4254), derived from
    // the key bundle in the secret store, exactly as the daemon opens them.
    let store = crate::store::at_rest::AtRestStore::offline_from_config(
        crate::store::offline::open_offline(&config.store)?,
        &config,
    )
    .await?;
    let acl_ks = store.keyspace(keyspaces::ACL)?;

    let mut entries = list_acl_entries(&acl_ks).await?;
    if entries.is_empty() {
        println!("No ACL entries.");
        return Ok(());
    }
    entries.sort_by(|a, b| a.did.cmp(&b.did));

    // Names come from the entries' own labels. Promote them to their own
    // leading column — the label used to be tacked onto the end behind the
    // contexts, which is the last place an operator scans.
    let mut book = NameBook::new();
    for e in &entries {
        book.insert_opt(&e.did, e.label.as_deref(), NameSource::AclLabel);
    }
    for line in list_lines(&entries, &book, now_epoch()) {
        println!("{line}");
    }
    println!(
        "\n{} entr{}.",
        entries.len(),
        if entries.len() == 1 { "y" } else { "ies" }
    );
    Ok(())
}

/// The table: a heading, then one line per entry. DIDs are printed whole,
/// because `vtc acl remove --did` takes nothing less.
fn list_lines(entries: &[VtcAclEntry], book: &NameBook, now: u64) -> Vec<String> {
    let show_names = book.names_any(entries.iter().map(|e| e.did.as_str()));
    let did_width = entries
        .iter()
        .map(|e| shown(&e.did).chars().count())
        .max()
        .unwrap_or(0);
    let line = |name: &str, did: &str, role: &str, expires: &str, administration: &str| {
        let name = if show_names {
            format!("{name:<24} ")
        } else {
            String::new()
        };
        format!("   {name}{did:<did_width$} {role:<14} {expires:<12} {administration}")
    };
    let mut lines = vec![line("NAME", "DID", "ROLE", "EXPIRES", "ADMINISTRATION")];
    for e in entries {
        let expires = match e.expires_at {
            None => "never".to_string(),
            Some(t) if t <= now => "EXPIRED".to_string(),
            Some(t) => format!("{}s", t - now),
        };
        // The administrative authority, said in words: "everything" only
        // for a community administrator holding its full ceiling, "nothing"
        // for an entry with no administrative role (#746 class: never let two
        // different authorities print alike).
        lines.push(line(
            &shown(&book.name_of(&e.did).unwrap_or_else(|| "\u{2014}".into())),
            &shown(&e.did),
            &e.role.to_string(),
            &shown(&expires),
            &shown(&describe_authority(&e.admin)),
        ));
    }
    lines
}

/// `vtc acl add` — create or overwrite the ACL entry for a DID.
pub struct AclAddArgs {
    pub config_path: Option<PathBuf>,
    pub did: String,
    pub role: String,
    pub label: Option<String>,
    /// Refused unless empty: a community holds no contexts (VTI-VTC-010).
    pub contexts: Vec<String>,
    /// `--admin-role`: the administrative role. Absent, the one the community
    /// role implies (`admin` → `community-admin`).
    pub admin_role: Option<String>,
    /// `--capability cap[@resource]`, repeatable: narrow the role's ceiling to
    /// these. Absent, the full ceiling.
    pub capabilities: Vec<String>,
    /// Expiry, in seconds from now. `None` → no expiry.
    pub expires: Option<u64>,
}

pub async fn run_acl_add(args: AclAddArgs) -> CliResult {
    // Parse everything first so a typo fails before we touch the store.
    let role = VtcRole::from_str(&args.role)?;
    role.refuse_unassignable()?;
    if !args.contexts.is_empty() {
        return Err(format!(
            "a community holds no contexts (VTI-VTC-010), so --contexts {} cannot be held — \
             narrow administrative authority with --admin-role and --capability instead",
            args.contexts.join(",")
        )
        .into());
    }
    let admin = authority_from_args(&role, args.admin_role.as_deref(), &args.capabilities)?;

    let config = AppConfig::load(args.config_path)?;
    // Encrypted keyspaces open under the storage key (SEC-4254), derived from
    // the key bundle in the secret store, exactly as the daemon opens them.
    let store = crate::store::at_rest::AtRestStore::offline_from_config(
        crate::store::offline::open_offline(&config.store)?,
        &config,
    )
    .await?;
    let acl_ks = store.keyspace(keyspaces::ACL)?;

    let now = now_epoch();
    let label = args.label;
    let expires_at = args.expires.map(|ttl| now.saturating_add(ttl));
    // Built on the entry as stored when the write lands — created only while
    // the DID has none, replaced only while it is still the one read — so the
    // grants and creation time it carries over are never stale.
    let (entry, existed) = upsert_acl_entry(
        &acl_ks,
        &args.did,
        crate::acl::AclWriteRetry::attempts(),
        |existing| {
            let entry = VtcAclEntry {
                did: args.did.clone(),
                role: role.clone(),
                label: label.clone(),
                admin: admin.clone(),
                // An operator-written entry derives from no granter's authority.
                delegated_by: None,
                // Preserve the original creation time on update.
                created_at: existing.as_ref().map(|e| e.created_at).unwrap_or(now),
                created_by: "cli:acl-add".into(),
                updated_at: None,
                updated_by: None,
                expires_at,
                resource_grants: existing
                    .as_ref()
                    .map(|e| e.resource_grants.clone())
                    .unwrap_or_default(),
                group_grants: existing
                    .as_ref()
                    .map(|e| e.group_grants.clone())
                    .unwrap_or_default(),
                // Written by the operator, not by the subject (VTI-ACL-052 item 2).
                label_set_by_subject: false,
                lineage: Default::default(),
                suspension: None,
            };
            Ok((Some(entry), existing.is_some()))
        },
    )
    .await?;
    let entry = entry.ok_or("the ACL entry was not written")?;
    // The break-glass bypasses the consent and attrition rules; the daemon
    // audits that it did on its next boot (VTI-APV-014).
    crate::install::record_offline_acl_write(
        &store,
        "vtc acl add",
        "grant",
        &entry.did,
        Some(&entry.role),
        &entry
            .admin
            .effective()
            .iter()
            .map(CapRef::display)
            .collect::<Vec<_>>(),
    )
    .await?;
    store.persist().await?;

    println!(
        "{} ACL entry for {} (role {}; {}).",
        if existed { "Updated" } else { "Added" },
        shown(&args.did),
        shown(&entry.role.to_string()),
        shown(&describe_authority(&entry.admin))
    );
    Ok(())
}

/// The administrative authority the offline CLI writes: `--admin-role` (or
/// what the community role implies) at its full ceiling, narrowed to
/// `--capability` grants when any are given. Checked against the role's
/// ceiling like any grant (VTI-ACL-031); the operator is not bounded by a
/// granter (`vtc-admin-roles.md` §2), but an entry that could never be held
/// is still refused.
pub fn authority_from_args(
    role: &VtcRole,
    admin_role: Option<&str>,
    capabilities: &[String],
) -> Result<AdminAuthority, Box<dyn std::error::Error>> {
    let admin_role = match admin_role {
        Some("none" | "member") => None,
        Some(r) => Some(r.parse::<AdminRole>()?),
        None => role.implied_admin_role(),
    };
    let mut admin = match admin_role {
        Some(r) => AdminAuthority::for_role(r),
        None => AdminAuthority::none(),
    };
    if !capabilities.is_empty() {
        let grants = capabilities
            .iter()
            .map(|c| c.parse::<CapRef>().map(CapabilityGrant::from))
            .collect::<Result<Vec<_>, _>>()?;
        admin.capabilities = CapabilityScope::listed(grants)?;
    }
    admin
        .validate_against_ceiling()
        .map_err(|e| e.to_string())?;
    Ok(admin)
}

/// One line saying what an entry may administer.
pub fn describe_authority(admin: &AdminAuthority) -> String {
    let Some(role) = admin.admin_role.as_ref() else {
        return "nothing (no administrative role)".into();
    };
    if !admin.act.is_all() {
        return format!("{role}: acts nowhere (approves only)");
    }
    if *role == AdminRole::CommunityAdmin && admin.capabilities == CapabilityScope::Ceiling {
        return format!("{role}: everything");
    }
    let caps: Vec<String> = admin.effective().iter().map(CapRef::display).collect();
    if caps.is_empty() {
        format!("{role}: nothing")
    } else {
        format!("{role}: {}", caps.join(", "))
    }
}

/// `vtc acl remove` — delete the ACL entry for a DID. An error when there is
/// none, so that a mistyped or shortened DID never passes for a removal.
pub async fn run_acl_remove(config_path: Option<PathBuf>, did: String) -> CliResult {
    let config = AppConfig::load(config_path)?;
    // Encrypted keyspaces open under the storage key (SEC-4254), derived from
    // the key bundle in the secret store, exactly as the daemon opens them.
    let store = crate::store::at_rest::AtRestStore::offline_from_config(
        crate::store::offline::open_offline(&config.store)?,
        &config,
    )
    .await?;
    let acl_ks = store.keyspace(keyspaces::ACL)?;

    // A row that does not decode is still a row: removing it is the fix the
    // boot-time ACL migration names for one it cannot map.
    let present = match get_acl_entry(&acl_ks, &did).await {
        Ok(entry) => entry.is_some(),
        Err(_) => true,
    };
    if !present {
        let mut refusal = format!(
            "no ACL entry for {did}, so nothing was removed. The DID has to be whole, as \
             `vtc acl list` prints it.",
            did = shown(&did)
        );
        if let Some(now) = crate::acl::moves::moved_to(&acl_ks, &did).await? {
            refusal.push_str(&format!(
                " The entry it had has moved to a new key and is now {now}.",
                now = shown(&now)
            ));
        }
        return Err(refusal.into());
    }
    // A departure (VTI-ACL-074): what the entry wrote is suspended in the
    // batch that removes it, for an administrator to re-establish or let lapse.
    let suspended = crate::acl::departure::remove_offline(&acl_ks, &did, "vtc:acl-cli").await?;
    if !suspended.is_empty() {
        println!(
            "Suspended {} dependant(s) {did} wrote; an administrator can re-establish them \
             (acl/suspended/re-establish/0.1) before they are withdrawn.",
            suspended.len(),
            did = shown(&did)
        );
    }
    // Their admissions to the community's rooms are owed a removal, which the daemon's
    // departure worker drives when it next runs (`crate::rooms::departures`).
    let owed = crate::rooms::community::CommunityRooms::new(
        store.keyspace(keyspaces::COMMUNITY_ROOMS)?,
        None,
    )
    .record_departure(
        &did,
        crate::rooms::community::DepartureCause::AclRemoved,
        SystemTime::now(),
    )
    .await?;
    crate::install::record_offline_acl_write(&store, "vtc acl remove", "remove", &did, None, &[])
        .await?;
    store.persist().await?;
    println!("Removed ACL entry for {did}.", did = shown(&did));
    if owed > 0 {
        println!(
            "{did} is owed removal from {owed} room(s) the community owns; the daemon removes \
             them when it next runs.",
            did = shown(&did)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_prints_every_did_whole() {
        let dids = [
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:webvh:QmZ3sJ8kLmN4pQrStUvWxYz1234567890abcdefghijkl:community.example.com:members:alice",
        ];
        let mut entries: Vec<VtcAclEntry> = dids
            .iter()
            .map(|did| VtcAclEntry {
                did: (*did).into(),
                role: VtcRole::Member,
                label: None,
                admin: AdminAuthority::none(),
                delegated_by: None,
                created_at: 0,
                created_by: "test".into(),
                updated_at: None,
                updated_by: None,
                expires_at: None,
                resource_grants: Vec::new(),
                group_grants: Vec::new(),
                label_set_by_subject: false,
                lineage: Default::default(),
                suspension: None,
            })
            .collect();
        for label in [None, Some("Alice".to_string())] {
            entries[1].label = label;
            let mut book = NameBook::new();
            for e in &entries {
                book.insert_opt(&e.did, e.label.as_deref(), NameSource::AclLabel);
            }
            let lines = list_lines(&entries, &book, 1);
            assert_eq!(lines.len(), 3, "{lines:?}");
            for (line, did) in lines[1..].iter().zip(dids) {
                assert!(line.split_whitespace().any(|w| w == did), "{line}");
            }
        }
    }
}
