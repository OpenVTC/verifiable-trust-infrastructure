use crate::store::keyspaces;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;

use crate::acl::{VtcAclEntry, VtcRole};

use crate::config::AppConfig;

pub struct CreateDidKeyArgs {
    pub config_path: Option<PathBuf>,
    pub admin: bool,
    pub label: Option<String>,
}

pub async fn run_create_did_key(args: CreateDidKeyArgs) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(args.config_path)?;
    // Encrypted keyspaces open under the storage key (SEC-4254), derived from
    // the key bundle in the secret store, exactly as the daemon opens them.
    let store = crate::store::at_rest::AtRestStore::offline_from_config(
        crate::store::offline::open_offline(&config.store)?,
        &config,
    )
    .await?;

    let (did, private_key_multibase, _) = vta_sdk::did_key::generate_did_key()?;

    // Optionally create ACL entry
    if args.admin {
        let acl_ks = store.keyspace(keyspaces::ACL)?;
        let entry = VtcAclEntry {
            did: did.clone(),
            role: VtcRole::Admin,
            label: args.label.clone(),
            // A community administrator with the full ceiling
            // (`vtc-admin-roles.md` §9: the offline admin is community-admin).
            admin: crate::acl::AdminAuthority::community_admin(),
            delegated_by: None,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            created_by: "cli:create-did-key".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        };
        // A freshly generated DID has no entry; created only while that holds.
        crate::acl::create_acl_entry_if_absent(&acl_ks, &entry, None)
            .await?
            .map_err(|r| crate::acl::create_refusal(&entry.did, r))?;
        // An unrestricted admin made offline, without the consent the daemon
        // requires — audited as the break-glass it is on the next boot.
        crate::install::record_offline_acl_write(
            &store,
            "vtc create-did-key --admin",
            "grant",
            &entry.did,
            Some(&entry.role),
            &entry.capability_list(),
        )
        .await?;
        eprintln!("ACL entry created: {} (admin)", did);
        // The label was already being stored and never shown, so an operator
        // who named the key had no confirmation it took.
        if let Some(ref label) = args.label {
            eprintln!("Name: {label}");
        }
    }

    // Persist all writes
    store.persist().await?;

    eprintln!("DID: {did}");

    // When --admin is set, print a credential bundle to stdout.
    //
    // This is the canonical `vta_sdk::CredentialBundle` shape — the same
    // envelope a VTA emits — so the CLI importer parses VTC- and
    // VTA-issued admin credentials with one type. The bundle's
    // `vtaDid` / `vtaUrl` fields name the *issuing authority*; for a
    // VTC-issued credential that authority is this VTC, so we pass the
    // VTC's own DID / URL. (Not a copy-paste bug — building via the
    // typed bundle keeps it from drifting out of the shared contract,
    // whose `deny_unknown_fields` would reject a renamed key.)
    if args.admin {
        let vtc_did = config.vtc_did.unwrap_or_default();
        let mut bundle = vta_sdk::credentials::CredentialBundle::new(
            did.clone(),
            private_key_multibase,
            vtc_did,
        );
        if let Some(url) = &config.public_url {
            bundle = bundle.vta_url(url.clone());
        }
        let bundle_json = serde_json::to_string(&bundle)?;
        let credential = BASE64.encode(bundle_json.as_bytes());
        eprintln!();
        eprintln!("Credential:");
        println!("{credential}");
    }

    Ok(())
}
