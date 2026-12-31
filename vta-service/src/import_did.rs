use std::path::PathBuf;
use vti_common::terminal::shown;

use dialoguer::{Confirm, Select};

use crate::acl::{
    AclEntry, Role, create_acl_entry_if_absent, get_acl_entry_with_bytes,
    replace_acl_entry_if_unchanged,
};
use crate::cli_store::CliStore;
use crate::config::AppConfig;

pub struct ImportDidArgs {
    pub config_path: Option<PathBuf>,
    pub did: String,
    pub role: Option<String>,
    pub label: Option<String>,
    pub context: Vec<String>,
}

pub async fn run_import_did(args: ImportDidArgs) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(args.config_path)?;
    let cs = CliStore::open(&config).await?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    // Validate DID format
    if !args.did.starts_with("did:") {
        return Err("invalid DID: must start with \"did:\"".into());
    }
    // Never a DID document's key as the subject's credential (VTI-KEY-021).
    cs.refuse_a_did_documents_key(&args.did).await?;

    // Determine role
    let role = match args.role {
        Some(r) => Role::parse(&r)?,
        None => {
            let roles = ["admin", "initiator", "application", "reader"];
            let selection = Select::new()
                .with_prompt("Select role for this DID")
                .items(roles)
                .default(0)
                .interact()?;
            Role::parse(roles[selection])?
        }
    };

    // Check for existing entry. Its bytes are kept so the write below replaces
    // only the entry the operator was shown and agreed to overwrite.
    let existing = get_acl_entry_with_bytes(&acl_ks, &args.did).await?;
    if let Some((existing, _)) = &existing {
        eprintln!(
            "ACL entry already exists for {} (role: {})",
            args.did, existing.role
        );
        if !Confirm::new()
            .with_prompt("Overwrite?")
            .default(false)
            .interact()?
        {
            eprintln!("Aborted.");
            return Ok(());
        }
    }

    let entry = AclEntry::new(args.did.clone(), role.clone(), "cli:import-did")
        .with_label(args.label.clone())
        .with_contexts(args.context.clone());

    // One conditional write: a create only while the DID still has no entry,
    // an overwrite only while the entry is still the one shown above. An entry
    // written or changed meanwhile (by the running service, say) is kept.
    let written = match existing {
        None => create_acl_entry_if_absent(&acl_ks, &entry, None)
            .await?
            .is_ok(),
        Some((_, bytes)) => replace_acl_entry_if_unchanged(&acl_ks, bytes, &entry, None).await?,
    };
    if !written {
        return Err(format!(
            "the ACL entry for {} changed while this import ran; nothing was written — run \
             the command again to see it as it is now",
            args.did
        )
        .into());
    }
    cs.persist().await?;

    // Print summary
    eprintln!();
    eprintln!("DID imported: {}", args.did);
    eprintln!("Role: {role}");
    if args.context.is_empty() {
        eprintln!("Contexts: unrestricted");
    } else {
        eprintln!("Contexts: {}", args.context.join(", "));
    }
    if let Some(label) = &args.label {
        eprintln!("Label: {label}", label = shown(label));
    }

    // Print connection info for the DID owner
    eprintln!();
    eprintln!("--- Connection info (share with DID owner) ---");
    if let Some(vta_did) = &config.vta_did {
        eprintln!("Community VTA DID: {vta_did}", vta_did = shown(vta_did));
    } else {
        eprintln!("Community VTA DID: (not configured)");
    }
    if let Some(url) = &config.public_url {
        eprintln!("Community VTA URL: {url}", url = shown(url));
    } else {
        eprintln!("Community VTA URL: (not configured)");
    }

    Ok(())
}
